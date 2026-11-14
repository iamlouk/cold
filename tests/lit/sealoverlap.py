#!/usr/bin/env python3
"""Stretch an executable PT_LOAD so its RX seal reaches the writable one.

    sealoverlap.py <src> <dst> [rw-flags]

`mprotect` rounds a seal out to whole host pages (16 KiB on Apple Silicon), so
an executable segment whose `p_memsz` ends just short of the next segment still
seals over it. The loader has to refuse that image up front, because the guest's
first store to `.data` would otherwise fault with SIGBUS.

The patch sets the executable segment's `p_memsz` to one byte past the writable
segment's `p_vaddr`, which is the smallest change that makes the rounded seal
overlap. `rw-flags`, when given, replaces the writable segment's `p_flags` — pass
4 to make it read-only, which the guard must *not* reject.
"""
import struct
import sys

E_PHOFF = 0x20
E_PHNUM = 0x38
E_PHENTSIZE = 0x36

P_TYPE = 0x00
P_FLAGS = 0x04
P_VADDR = 0x10
P_MEMSZ = 0x28

PT_LOAD = 1
PF_X = 0x1
PF_W = 0x2


def main():
    src, dst = sys.argv[1], sys.argv[2]
    rw_flags = int(sys.argv[3], 0) if len(sys.argv) > 3 else None
    buf = bytearray(open(src, "rb").read())

    phoff = struct.unpack_from("<Q", buf, E_PHOFF)[0]
    phnum = struct.unpack_from("<H", buf, E_PHNUM)[0]
    entsize = struct.unpack_from("<H", buf, E_PHENTSIZE)[0]
    loads = [
        phoff + i * entsize
        for i in range(phnum)
        if struct.unpack_from("<I", buf, phoff + i * entsize + P_TYPE)[0] == PT_LOAD
    ]
    rx = next(p for p in loads if struct.unpack_from("<I", buf, p + P_FLAGS)[0] & PF_X)
    rw = next(p for p in loads if struct.unpack_from("<I", buf, p + P_FLAGS)[0] & PF_W)

    rx_vaddr = struct.unpack_from("<Q", buf, rx + P_VADDR)[0]
    rw_vaddr = struct.unpack_from("<Q", buf, rw + P_VADDR)[0]
    struct.pack_into("<Q", buf, rx + P_MEMSZ, rw_vaddr - rx_vaddr + 1)
    if rw_flags is not None:
        struct.pack_into("<I", buf, rw + P_FLAGS, rw_flags)

    open(dst, "wb").write(buf)


main()
