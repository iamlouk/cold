#!/usr/bin/env python3
"""Corrupt one field of an ELF file, so a lit test can check that the linker and
loader reject it cleanly instead of panicking.

    malformed.py <what> <src> <dst>

`what` is one of: shinfo, addralign, reloff, filesz, machine.
"""
import struct
import sys

# ELF64 header field offsets.
E_MACHINE = 0x12
E_PHOFF = 0x20
E_SHOFF = 0x28
E_SHENTSIZE = 0x3A
E_SHNUM = 0x3C

# ELF64 section header field offsets.
SH_TYPE = 0x04
SH_OFFSET = 0x18
SH_INFO = 0x2C
SH_ADDRALIGN = 0x30

# ELF64 program header field offsets.
P_FILESZ = 0x20
P_MEMSZ = 0x28

SHT_PROGBITS = 1
SHT_RELA = 4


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
    elif what == "machine":
        # An e_machine cold has no backend for: x86-64, which this project
        # deliberately does not support.
        struct.pack_into("<H", buf, E_MACHINE, 0x3E)
    else:
        raise SystemExit(f"unknown corruption: {what}")
    open(dst, "wb").write(buf)


main()
