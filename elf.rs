//! Minimal ELF64 little-endian types, parsing, and serialization.

pub const EI_NIDENT: usize = 16;
pub const ELF_MAGIC: [u8; 4] = *b"\x7fELF";
pub const ELFCLASS64: u8 = 2;
pub const ELFDATA2LSB: u8 = 1;
pub const EV_CURRENT: u32 = 1;

pub const ET_REL: u16 = 1;
pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;

pub const EM_AARCH64: u16 = 183;
pub const EM_RISCV: u16 = 243;

pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_INTERP: u32 = 3;
pub const PT_NOTE: u32 = 4;
pub const PT_PHDR: u32 = 6;
pub const PT_TLS: u32 = 7;
pub const PT_GNU_EH_FRAME: u32 = 0x6474_e550;
pub const PT_GNU_STACK: u32 = 0x6474_e551;
pub const PT_GNU_RELRO: u32 = 0x6474_e552;

pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

pub const SHT_NULL: u32 = 0;
pub const SHT_PROGBITS: u32 = 1;
pub const SHT_SYMTAB: u32 = 2;
pub const SHT_STRTAB: u32 = 3;
pub const SHT_RELA: u32 = 4;
pub const SHT_DYNAMIC: u32 = 6;
pub const SHT_NOTE: u32 = 7;
pub const SHT_NOBITS: u32 = 8;
pub const SHT_DYNSYM: u32 = 11;
pub const SHT_INIT_ARRAY: u32 = 14;
pub const SHT_FINI_ARRAY: u32 = 15;
pub const SHT_RELR: u32 = 19;
pub const SHT_GNU_HASH: u32 = 0x6fff_fff6;

pub const SHF_WRITE: u64 = 0x1;
pub const SHF_ALLOC: u64 = 0x2;
pub const SHF_EXECINSTR: u64 = 0x4;
pub const SHF_TLS: u64 = 0x400;

pub const SHN_UNDEF: u16 = 0;
pub const SHN_ABS: u16 = 0xfff1;

pub const STB_LOCAL: u8 = 0;
pub const STB_GLOBAL: u8 = 1;
pub const STB_WEAK: u8 = 2;

/// A symbol whose value is a function returning the real implementation's address.
pub const STT_GNU_IFUNC: u8 = 10;

pub const DT_NULL: i64 = 0;
pub const DT_NEEDED: i64 = 1;
pub const DT_PLTRELSZ: i64 = 2;
pub const DT_PLTGOT: i64 = 3;
pub const DT_HASH: i64 = 4;
pub const DT_STRTAB: i64 = 5;
pub const DT_SYMTAB: i64 = 6;
pub const DT_RELA: i64 = 7;
pub const DT_RELASZ: i64 = 8;
pub const DT_RELAENT: i64 = 9;
pub const DT_STRSZ: i64 = 10;
pub const DT_SYMENT: i64 = 11;
pub const DT_INIT: i64 = 12;
pub const DT_FINI: i64 = 13;
pub const DT_SONAME: i64 = 14;
pub const DT_RPATH: i64 = 15;
pub const DT_REL: i64 = 17;
pub const DT_RELSZ: i64 = 18;
pub const DT_RELENT: i64 = 19;
pub const DT_PLTREL: i64 = 20;
pub const DT_TEXTREL: i64 = 22;
pub const DT_JMPREL: i64 = 23;
pub const DT_BIND_NOW: i64 = 24;
pub const DT_INIT_ARRAY: i64 = 25;
pub const DT_FINI_ARRAY: i64 = 26;
pub const DT_INIT_ARRAYSZ: i64 = 27;
pub const DT_FINI_ARRAYSZ: i64 = 28;
pub const DT_RUNPATH: i64 = 29;
pub const DT_FLAGS: i64 = 30;
pub const DT_PREINIT_ARRAY: i64 = 32;
pub const DT_PREINIT_ARRAYSZ: i64 = 33;
pub const DT_RELRSZ: i64 = 35;
pub const DT_RELR: i64 = 36;
pub const DT_RELRENT: i64 = 37;
pub const DT_FLAGS_1: i64 = 0x6fff_fffb;
/// `DT_FLAGS_1` bit: the image is a position-independent executable.
pub const DF_1_PIE: u64 = 0x0800_0000;
pub const DT_VERSYM: i64 = 0x6fff_fff0;
pub const DT_GNU_HASH: i64 = 0x6fff_fef5;
pub const DT_VERDEF: i64 = 0x6fff_fffc;
pub const DT_VERDEFNUM: i64 = 0x6fff_fffd;
pub const DT_VERNEED: i64 = 0x6fff_fffe;
pub const DT_VERNEEDNUM: i64 = 0x6fff_ffff;

pub const EHDR_SIZE: usize = 64;
pub const PHDR_SIZE: usize = 56;
pub const SHDR_SIZE: usize = 64;
pub const SYM_SIZE: usize = 24;
pub const RELA_SIZE: usize = 24;
pub const DYN_SIZE: usize = 16;

pub fn align_up(x: u64, a: u64) -> u64 {
    if a <= 1 {
        return x;
    }
    (x + a - 1) & !(a - 1)
}

/// [`align_up`] for a value that came out of a file, where `x + a - 1` can wrap.
pub fn checked_align_up(x: u64, a: u64) -> Option<u64> {
    if a <= 1 {
        return Some(x);
    }
    x.checked_add(a - 1).map(|v| v & !(a - 1))
}

pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn at(buf: &'a [u8], pos: usize) -> Self {
        Self { buf, pos }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.pos.checked_add(n).is_none_or(|e| e > self.buf.len()) {
            return Err(format!("read out of bounds at {:#x} (+{n})", self.pos));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    pub fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    pub fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    pub fn i64(&mut self) -> Result<i64, String> {
        Ok(self.u64()? as i64)
    }
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], String> {
        self.take(n)
    }
    pub fn pos(&self) -> usize {
        self.pos
    }
}

pub struct Writer {
    pub buf: Vec<u8>,
}

impl Default for Writer {
    fn default() -> Self {
        Self::new()
    }
}

impl Writer {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }
    pub fn with_capacity(n: usize) -> Self {
        Self {
            buf: Vec::with_capacity(n),
        }
    }
    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    pub fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn bytes(&mut self, v: &[u8]) {
        self.buf.extend_from_slice(v);
    }
    /// No caller: a `Writer` is never asked whether it is empty, only how long it is.
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.buf.len()
    }
    /// Overwrite bytes at an existing offset (used to stamp ehdr/phdrs into the image).
    pub fn write_at(&mut self, off: usize, v: &[u8]) {
        self.buf[off..off + v.len()].copy_from_slice(v);
    }
}

pub struct Ehdr {
    pub e_type: u16,
    pub machine: u16,
    pub entry: u64,
    pub phoff: u64,
    pub shoff: u64,
    pub phnum: u16,
    pub shnum: u16,
    pub shstrndx: u16,
}

pub fn parse_ehdr(buf: &[u8]) -> Result<Ehdr, String> {
    if buf.len() < EI_NIDENT || buf[0..4] != ELF_MAGIC {
        return Err("not an ELF file".into());
    }
    let mut r = Reader::at(buf, 0);
    let ident = r.bytes(EI_NIDENT)?;
    if ident[4] != ELFCLASS64 || ident[5] != ELFDATA2LSB {
        return Err("only 64-bit little-endian ELF supported".into());
    }
    let e_type = r.u16()?;
    let machine = r.u16()?;
    let _version = r.u32()?;
    let entry = r.u64()?;
    let phoff = r.u64()?;
    let shoff = r.u64()?;
    let _flags = r.u32()?;
    let _ehsize = r.u16()?;
    let _phentsize = r.u16()?;
    let phnum = r.u16()?;
    let _shentsize = r.u16()?;
    let shnum = r.u16()?;
    let shstrndx = r.u16()?;
    Ok(Ehdr {
        e_type,
        machine,
        entry,
        phoff,
        shoff,
        phnum,
        shnum,
        shstrndx,
    })
}

pub struct Phdr {
    pub p_type: u32,
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub align: u64,
}

pub fn parse_phdrs(buf: &[u8], phoff: u64, phnum: u16) -> Result<Vec<Phdr>, String> {
    let mut out = Vec::with_capacity(phnum as usize);
    let mut r = Reader::at(buf, phoff as usize);
    for _ in 0..phnum {
        let p_type = r.u32()?;
        let flags = r.u32()?;
        let offset = r.u64()?;
        let vaddr = r.u64()?;
        let _paddr = r.u64()?;
        let filesz = r.u64()?;
        let memsz = r.u64()?;
        let align = r.u64()?;
        out.push(Phdr {
            p_type,
            flags,
            offset,
            vaddr,
            filesz,
            memsz,
            align,
        });
    }
    Ok(out)
}

pub struct Shdr {
    pub name_off: u32,
    pub sh_type: u32,
    pub flags: u64,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub info: u32,
    pub addralign: u64,
    pub entsize: u64,
}

pub fn parse_shdrs(buf: &[u8], shoff: u64, shnum: u16) -> Result<Vec<Shdr>, String> {
    let mut out = Vec::with_capacity(shnum as usize);
    let mut r = Reader::at(buf, shoff as usize);
    for _ in 0..shnum {
        out.push(Shdr {
            name_off: r.u32()?,
            sh_type: r.u32()?,
            flags: r.u64()?,
            addr: r.u64()?,
            offset: r.u64()?,
            size: r.u64()?,
            link: r.u32()?,
            info: r.u32()?,
            addralign: r.u64()?,
            entsize: r.u64()?,
        });
    }
    Ok(out)
}

/// The smallest page the ELF format allows (`p_align`).
pub const PAGE_SIZE: u64 = 0x1000;
/// The largest section alignment we accept: 64 KiB, the biggest page any target uses.
pub const MAX_SECTION_ALIGN: u64 = 0x1_0000;
/// Alignment between the R-X and RW segments. Must be at least the host's VM page
/// size: the loader seals R-X with `mprotect`, which rounds up to 16 KiB on Apple
/// Silicon, so a 4 KiB gap would let the seal swallow `.data`.
pub const SEGMENT_ALIGN: u64 = 0x4000;

/// The NUL-terminated string at `off` in `strtab`, borrowed from it. A name that is
/// not UTF-8 is an error, not a lossy replacement: a mangled name compares equal.
pub fn str_at(strtab: &[u8], off: u32) -> Result<&str, String> {
    if off as usize >= strtab.len() {
        return Err(format!("string offset {off:#x} out of range"));
    }
    let end = strtab[off as usize..]
        .iter()
        .position(|&b| b == 0)
        .map(|p| off as usize + p)
        .ok_or("unterminated string in strtab")?;
    std::str::from_utf8(&strtab[off as usize..end])
        .map_err(|_| format!("string at {off:#x} is not UTF-8"))
}

pub struct Symbol<'a> {
    pub name: &'a str,
    pub bind: u8,
    pub shndx: u16,
    pub value: u64,
}

pub struct Rela {
    pub offset: u64,
    pub sym: u32,
    pub rtype: u32,
    pub addend: i64,
}

pub struct Section<'a> {
    pub name: &'a str,
    pub sh_type: u32,
    pub flags: u64,
    pub addralign: u64,
    /// `sh_size`. For SHT_NOBITS this is the only size there is: `data` is empty.
    pub size: u64,
    /// The section's bytes, borrowed from the file. Empty for SHT_NOBITS.
    pub data: &'a [u8],
}

impl Section<'_> {
    /// Bytes this section contributes to the image (file bytes, or `.bss` size).
    pub fn image_len(&self) -> u64 {
        if self.sh_type == SHT_NOBITS {
            self.size
        } else {
            self.data.len() as u64
        }
    }
}

/// A parsed relocatable object file (ET_REL). Borrows its names and section bytes
/// from the file, so the caller has to keep that buffer alive.
pub struct Object<'a> {
    pub machine: u16,
    pub sections: Vec<Section<'a>>,
    pub symbols: Vec<Symbol<'a>>,
    /// (target section index, relocations into that section)
    pub relas: Vec<(usize, Vec<Rela>)>,
}

pub fn parse_object(buf: &[u8]) -> Result<Object<'_>, String> {
    let ehdr = parse_ehdr(buf)?;
    if ehdr.e_type != ET_REL {
        return Err(format!(
            "expected ET_REL object, got e_type={}",
            ehdr.e_type
        ));
    }
    let shdrs = parse_shdrs(buf, ehdr.shoff, ehdr.shnum)?;
    let shstr = section_data(buf, &shdrs, ehdr.shstrndx as usize)?;
    let mut sections = Vec::with_capacity(shdrs.len());
    for (i, sh) in shdrs.iter().enumerate() {
        let name = if i == 0 {
            ""
        } else {
            str_at(shstr, sh.name_off)?
        };
        // A bogus alignment would overflow the layout arithmetic downstream.
        if sh.addralign > MAX_SECTION_ALIGN || (sh.addralign > 1 && !sh.addralign.is_power_of_two())
        {
            return Err(format!(
                "section {i} ({name}): sh_addralign {:#x} is not a usable alignment \
                 (power of two, at most {MAX_SECTION_ALIGN:#x})",
                sh.addralign
            ));
        }
        let data = section_data(buf, &shdrs, i)?;
        sections.push(Section {
            name,
            sh_type: sh.sh_type,
            flags: sh.flags,
            addralign: sh.addralign,
            size: sh.size,
            data,
        });
    }
    Ok(Object {
        machine: ehdr.machine,
        sections,
        symbols: parse_symtab(buf, &shdrs)?,
        relas: parse_relas(buf, &shdrs)?,
    })
}

/// Every SHT_SYMTAB in the file, concatenated; works on any ELF, not just ET_REL.
pub fn parse_symtab<'a>(buf: &'a [u8], shdrs: &[Shdr]) -> Result<Vec<Symbol<'a>>, String> {
    let mut out = Vec::new();
    for (i, sh) in shdrs.iter().enumerate() {
        if sh.sh_type != SHT_SYMTAB {
            continue;
        }
        let strtab = section_data(buf, shdrs, sh.link as usize)?;
        let data = section_data(buf, shdrs, i)?;
        let mut r = Reader::at(data, 0);
        while r.pos() < data.len() {
            let name_off = r.u32()?;
            let info = r.u8()?;
            let _other = r.u8()?;
            let shndx = r.u16()?;
            let value = r.u64()?;
            let _size = r.u64()?;
            out.push(Symbol {
                name: str_at(strtab, name_off)?,
                bind: info >> 4,
                shndx,
                value,
            });
        }
    }
    Ok(out)
}

/// Every SHT_RELA in the file, as (target section index, relocations).
pub fn parse_relas(buf: &[u8], shdrs: &[Shdr]) -> Result<Vec<(usize, Vec<Rela>)>, String> {
    let mut out = Vec::new();
    for (i, sh) in shdrs.iter().enumerate() {
        if sh.sh_type != SHT_RELA {
            continue;
        }
        let target = sh.info as usize;
        if target >= shdrs.len() {
            return Err(format!(
                "rela section {i}: sh_info {target} is not a section index"
            ));
        }
        let data = section_data(buf, shdrs, i)?;
        let mut r = Reader::at(data, 0);
        let mut v = Vec::new();
        while r.pos() < data.len() {
            let offset = r.u64()?;
            let info = r.u64()?;
            let addend = r.i64()?;
            v.push(Rela {
                offset,
                sym: (info >> 32) as u32,
                rtype: (info & 0xffff_ffff) as u32,
                addend,
            });
        }
        out.push((target, v));
    }
    Ok(out)
}

fn section_data<'a>(buf: &'a [u8], shdrs: &[Shdr], idx: usize) -> Result<&'a [u8], String> {
    let sh = shdrs
        .get(idx)
        .ok_or_else(|| format!("section index {idx} out of range"))?;
    if sh.sh_type == SHT_NOBITS {
        return Ok(&[]);
    }
    let off = sh.offset as usize;
    let end = off
        .checked_add(sh.size as usize)
        .ok_or("section size overflow")?;
    buf.get(off..end)
        .ok_or_else(|| "section data out of bounds".into())
}

pub fn serialize_ehdr(w: &mut Writer, e: &Ehdr) {
    w.bytes(&ELF_MAGIC);
    w.u8(ELFCLASS64);
    w.u8(ELFDATA2LSB);
    w.u8(EV_CURRENT as u8);
    w.bytes(&[0; EI_NIDENT - 7]); // EI_PAD
    w.u16(e.e_type);
    w.u16(e.machine);
    w.u32(EV_CURRENT);
    w.u64(e.entry);
    w.u64(e.phoff);
    w.u64(e.shoff);
    w.u32(0); // e_flags
    w.u16(EHDR_SIZE as u16);
    w.u16(PHDR_SIZE as u16);
    w.u16(e.phnum);
    w.u16(SHDR_SIZE as u16);
    w.u16(e.shnum);
    w.u16(e.shstrndx);
}

pub fn serialize_phdr(w: &mut Writer, p: &Phdr) {
    w.u32(p.p_type);
    w.u32(p.flags);
    w.u64(p.offset);
    w.u64(p.vaddr);
    w.u64(p.vaddr); // p_paddr
    w.u64(p.filesz);
    w.u64(p.memsz);
    w.u64(p.align);
}

pub fn serialize_shdr(w: &mut Writer, sh: &Shdr) {
    w.u32(sh.name_off);
    w.u32(sh.sh_type);
    w.u64(sh.flags);
    w.u64(sh.addr);
    w.u64(sh.offset);
    w.u64(sh.size);
    w.u32(sh.link);
    w.u32(sh.info);
    w.u64(sh.addralign);
    w.u64(sh.entsize);
}

pub fn serialize_sym(w: &mut Writer, name_off: u32, bind: u8, shndx: u16, value: u64) {
    w.u32(name_off);
    w.u8(bind << 4); // st_info, type NOTYPE
    w.u8(0); // st_other
    w.u16(shndx);
    w.u64(value);
    w.u64(0); // st_size
}

pub fn serialize_rela(w: &mut Writer, offset: u64, sym: u32, rtype: u32, addend: i64) {
    w.u64(offset);
    w.u64(((sym as u64) << 32) | rtype as u64);
    w.i64(addend);
}

pub fn serialize_dyn(w: &mut Writer, tag: i64, val: u64) {
    w.i64(tag);
    w.u64(val);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn align_up_basic() {
        assert_eq!(align_up(0, 16), 0);
        assert_eq!(align_up(1, 16), 16);
        assert_eq!(align_up(16, 16), 16);
        assert_eq!(align_up(17, 16), 32);
        assert_eq!(align_up(123, 1), 123);
    }

    /// The alignment comes out of the file, so `x + a - 1` can wrap: `align_up`
    /// would panic on that in a debug build and wrap silently in a release one.
    #[test]
    fn checked_align_up_refuses_a_sum_that_wraps() {
        assert_eq!(checked_align_up(0, 16), Some(0));
        assert_eq!(checked_align_up(17, 16), Some(32));
        assert_eq!(checked_align_up(123, 1), Some(123));
        assert_eq!(checked_align_up(123, 0), Some(123));
        assert_eq!(checked_align_up(u64::MAX, 16), None);
        assert_eq!(checked_align_up(u64::MAX - 14, 16), None);
        // The last value whose `x + a - 1` still fits, so the boundary is pinned
        // rather than "somewhere near the top".
        assert_eq!(checked_align_up(u64::MAX - 15, 16), Some(u64::MAX - 15));
    }

    /// A header that is cut short must be an error, not a panic: this is the
    /// first thing that touches a file cold did not produce.
    #[test]
    fn parse_ehdr_refuses_a_truncated_header() {
        let mut w = Writer::new();
        serialize_ehdr(
            &mut w,
            &Ehdr {
                e_type: ET_DYN,
                machine: EM_AARCH64,
                entry: 0,
                phoff: 64,
                shoff: 0,
                phnum: 1,
                shnum: 0,
                shstrndx: 0,
            },
        );
        assert!(parse_ehdr(&w.buf).is_ok());
        for cut in [0, 4, EI_NIDENT, EHDR_SIZE - 1] {
            assert!(
                parse_ehdr(&w.buf[..cut]).is_err(),
                "{cut} bytes was accepted"
            );
        }
        // The magic alone is not enough: the class and the byte order are checked
        // before anything is read at an offset. Mutate in place and restore, so
        // there is no copy to keep alive.
        w.buf[4] = 1; // ELFCLASS32
        assert!(parse_ehdr(&w.buf).is_err());
        w.buf[4] = ELFCLASS64;
        w.buf[5] = 2; // ELFDATA2MSB
        assert!(parse_ehdr(&w.buf).is_err());
    }

    #[test]
    fn str_at_out_of_range_errors() {
        assert!(str_at(b"\0abc", 99).is_err());
        assert_eq!(str_at(b"\0abc\0", 1).unwrap(), "abc");
    }

    /// A name that is not UTF-8 is a malformed file, not a name to mangle.
    #[test]
    fn str_at_rejects_a_non_utf8_name() {
        assert!(str_at(b"\0\xff\xfe\0", 1).is_err());
    }

    #[test]
    fn ehdr_roundtrip() {
        let mut w = Writer::new();
        serialize_ehdr(
            &mut w,
            &Ehdr {
                e_type: ET_DYN,
                machine: EM_RISCV,
                entry: 0x1234,
                phoff: 64,
                shoff: 0x200,
                phnum: 2,
                shnum: 3,
                shstrndx: 2,
            },
        );
        let e = parse_ehdr(&w.buf).unwrap();
        assert_eq!(
            (e.e_type, e.machine, e.entry, e.phoff, e.shoff, e.phnum, e.shnum, e.shstrndx),
            (ET_DYN, EM_RISCV, 0x1234, 64, 0x200, 2, 3, 2)
        );
    }
}
