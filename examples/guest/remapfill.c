// The musl per-segment pass for a *middle* segment: whole-file PROT_EXEC mmap,
// then a MAP_FIXED re-map at a 4 KiB-aligned interior address whose length spans
// several host pages, file-backed, so the loader's fill has to read the new
// segment content back over the old whole-file mapping. Under hvf this used to
// fail with EFAULT: the re-map punched each host page into its own region and the
// fill's one-range access no longer found a single region for the whole span.
// argv[1] is the file to map (the fixture's own .elf).
#include "guest.h"

struct ehdr_min {
    u8 ident[16];
    u16 type, machine;
    u32 version;
    u64 entry, phoff, shoff;
    u32 flags;
    u16 ehsize, phentsize, phnum;
};
struct phdr_min {
    u32 type, flags;
    u64 offset, vaddr, paddr, filesz, memsz, align;
};

#define PT_LOAD 1

int guest_main(u64 *stack) {
    u64 argc = stack[0];
    char **argv = (char **)&stack[1];
    if (argc < 2) {
        fail("no file\n", 1);
    }
    i64 fd = sys4(SYS_OPENAT, -100 /*AT_FDCWD*/, (i64)argv[1], 0 /*O_RDONLY*/, 0);
    if (failed(fd)) {
        fail("open\n", 2);
    }
    struct ehdr_min eh;
    if (sys4(SYS_PREAD64, fd, (i64)&eh, sizeof eh, 0) != sizeof eh) {
        fail("pread ehdr\n", 3);
    }
    // A whole-file map covers every segment's vaddr range, like a loader's.
    u64 len = 0;
    for (u16 i = 0; i < eh.phnum; i++) {
        struct phdr_min ph;
        if (sys4(SYS_PREAD64, fd, (i64)&ph, sizeof ph, eh.phoff + (u64)i * sizeof ph)
            != sizeof ph) {
            fail("pread phdr\n", 4);
        }
        if (ph.type == PT_LOAD && ph.vaddr + ph.memsz > len) {
            len = ph.vaddr + ph.memsz;
        }
    }
    len = (len + 0xfff) & ~0xfffUL;
    char *whole = (char *)sys6(SYS_MMAP, 0, (i64)len, PROT_READ | PROT_EXEC,
                               MAP_PRIVATE, fd, 0);
    if (failed((i64)whole)) {
        fail("whole-file exec mmap\n", 5);
    }
    // Re-map an interior, 4 KiB-aligned span file-backed and writable, like musl's
    // re-map of a data segment, but from a *different* file offset so the new
    // content differs from what the whole-file map left there.
    u64 vaddr = 0x1000;  // where the re-map goes (4 KiB-aligned, interior)
    u64 foff = 0x400;    // file offset the segment is read from
    u64 rlen = 0x6000;   // spans a partial and a whole host page
    char *seg = (char *)sys6(SYS_MMAP, (i64)(whole + vaddr), (i64)rlen,
                             PROT_READ | PROT_WRITE, MAP_FIXED | MAP_PRIVATE, fd,
                             (i64)foff);
    if ((u64)seg != (u64)(whole + vaddr)) {
        fail("fixed remap\n", 7);
    }
    // The re-mapped span must now read back as the file's bytes at `foff`.
    char expect[0x40];
    if (sys4(SYS_PREAD64, fd, (i64)expect, sizeof expect, (i64)foff) != sizeof expect) {
        fail("pread expect\n", 8);
    }
    for (u64 i = 0; i < sizeof expect; i++) {
        if ((u8)seg[i] != (u8)expect[i]) {
            fail("content mismatch\n", 9);
        }
    }
    puts_raw("remap_fill=1\n");
    return 0;
}
