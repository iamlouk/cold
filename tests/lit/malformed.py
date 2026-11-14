#!/usr/bin/env python3
"""Corrupt one field of an ELF file, so a lit test can check that the linker and
loader reject it cleanly instead of panicking.

    malformed.py <what> <src> <dst>

`what` is one of: shinfo, addralign, reloff, filesz, nobits, poffset, machine,
symvalue.
"""
import struct
import sys

# ELF64 header field offsets.
E_MACHINE = 0x12
E_PHOFF = 0x20
E_SHOFF = 0x28
E_PHENTSIZE = 0x36
E_PHNUM = 0x38
E_SHENTSIZE = 0x3A
E_SHNUM = 0x3C

# ELF64 section header field offsets.
SH_TYPE = 0x04
SH_OFFSET = 0x18
SH_SIZE = 0x20
SH_INFO = 0x2C
SH_ADDRALIGN = 0x30
SH_ENTSIZE = 0x38

# ELF64 symbol table entry field offsets.
ST_NAME = 0x00
ST_SHNDX = 0x06
ST_VALUE = 0x08

# ELF64 program header field offsets.
P_TYPE = 0x00
P_OFFSET = 0x08
P_FILESZ = 0x20
P_MEMSZ = 0x28

PT_LOAD = 1

SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_RELA = 4
SHT_NOBITS = 8

SHN_UNDEF = 0
SHN_ABS = 0xFFF1


def shdr(buf, i):
    shoff = struct.unpack_from("<Q", buf, E_SHOFF)[0]
    entsize = struct.unpack_from("<H", buf, E_SHENTSIZE)[0]
    return shoff + i * entsize


def shnum(buf):
    return struct.unpack_from("<H", buf, E_SHNUM)[0]


def find_shdr(buf, sh_type):
    for i in range(shnum(buf)):
        off = shdr(buf, i)
        if struct.unpack_from("<I", buf, off + SH_TYPE)[0] == sh_type:
            return off
    raise SystemExit(f"no section of type {sh_type}")


def find_phdr(buf, p_type):
    phoff = struct.unpack_from("<Q", buf, E_PHOFF)[0]
    phentsize = struct.unpack_from("<H", buf, E_PHENTSIZE)[0]
    phnum = struct.unpack_from("<H", buf, E_PHNUM)[0]
    for i in range(phnum):
        off = phoff + i * phentsize
        if struct.unpack_from("<I", buf, off + P_TYPE)[0] == p_type:
            return off
    raise SystemExit(f"no program header of type {p_type}")


def main():
    what, src, dst = sys.argv[1], sys.argv[2], sys.argv[3]
    buf = bytearray(open(src, "rb").read())
    if what == "shinfo":
        # A .rela section whose sh_info is not a section index.
        struct.pack_into("<I", buf, find_shdr(buf, SHT_RELA) + SH_INFO, 999)
    elif what == "addralign":
        # sh_addralign that is not a power of two.
        struct.pack_into("<Q", buf, find_shdr(buf, SHT_PROGBITS) + SH_ADDRALIGN, 0x8000000000000000)
    elif what == "reloff":
        # A relocation whose r_offset overflows when added to the section base.
        rela = find_shdr(buf, SHT_RELA)
        off = struct.unpack_from("<Q", buf, rela + SH_OFFSET)[0]
        struct.pack_into("<Q", buf, off, 0xFFFFFFFFFFFFFFF0)
    elif what == "filesz":
        # A PT_LOAD whose filesz exceeds its memsz.
        phoff = struct.unpack_from("<Q", buf, E_PHOFF)[0]
        struct.pack_into("<Q", buf, phoff + P_FILESZ, 0x2000)
        struct.pack_into("<Q", buf, phoff + P_MEMSZ, 0x10)
    elif what == "nobits":
        # A SHT_NOBITS section has no file bytes to bound its sh_size, so a
        # hostile object can ask for more image than 64 bits can address.
        off = find_shdr(buf, SHT_PROGBITS)
        struct.pack_into("<I", buf, off + SH_TYPE, SHT_NOBITS)
        struct.pack_into("<Q", buf, off + SH_SIZE, 0xFFFFFFFFFFFFFFF0)
    elif what == "poffset":
        # A PT_LOAD whose p_offset is near the top of the address space, so
        # `p_offset + (vaddr - p_vaddr)` overflows when a vaddr is mapped back
        # to a file offset. It has to be a PT_LOAD: that is the only kind the
        # vaddr-to-offset walk looks at.
        struct.pack_into("<Q", buf, find_phdr(buf, PT_LOAD) + P_OFFSET, 0xFFFFFFFFFFFFFFF0)
    elif what == "symvalue":
        # A defined symbol whose st_value is near the top of the address space,
        # so adding it to its section base overflows. Mapping symbols (`$x`,
        # `$d`) are skipped: the linker treats those as absolute and never adds
        # a section base to them.
        symtab = find_shdr(buf, SHT_SYMTAB)
        off = struct.unpack_from("<Q", buf, symtab + SH_OFFSET)[0]
        size = struct.unpack_from("<Q", buf, symtab + SH_SIZE)[0]
        entsize = struct.unpack_from("<Q", buf, symtab + SH_ENTSIZE)[0]
        strtab = struct.unpack_from("<Q", buf, find_shdr(buf, SHT_STRTAB) + SH_OFFSET)[0]
        for i in range(size // entsize):
            sym = off + i * entsize
            shndx = struct.unpack_from("<H", buf, sym + ST_SHNDX)[0]
            name = struct.unpack_from("<I", buf, sym + ST_NAME)[0]
            if shndx in (SHN_UNDEF, SHN_ABS) or buf[strtab + name] == ord("$"):
                continue
            struct.pack_into("<Q", buf, sym + ST_VALUE, 0xFFFFFFFFFFFFFFF0)
            break
        else:
            raise SystemExit("no defined symbol to corrupt")
    elif what == "machine":
        # An e_machine cold has no backend for: x86-64, which this project
        # deliberately does not support.
        struct.pack_into("<H", buf, E_MACHINE, 0x3E)
    else:
        raise SystemExit(f"unknown corruption: {what}")
    open(dst, "wb").write(buf)


main()
