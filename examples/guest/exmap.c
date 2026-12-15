// The musl per-segment pass: map a whole file PROT_EXEC, then re-map the first
// page with MAP_FIXED and mprotect it PROT_EXEC. Only cold-managed code memory
// may go executable, so both re-maps must be accepted — under hvf this used to
// be refused because `is_code` was never true there. argv[1] is the file to
// map (the fixture's own .elf); the mapped length covers the last segment's
// vaddr+memsz, like a real loader's whole-file map.
#include "guest.h"

// The ELF64 header/phdr fields the length computation needs.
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
    struct linux_stat st;
    if (sys3(SYS_FSTAT, fd, (i64)&st, 0) != 0) {
        fail("fstat\n", 3);
    }
    // The whole-file map must cover every segment's vaddr range, not just the
    // file bytes: segments are page-aligned in vaddr but packed in the file.
    struct ehdr_min eh;
    if (sys4(SYS_PREAD64, fd, (i64)&eh, sizeof eh, 0) != sizeof eh) {
        fail("pread ehdr\n", 4);
    }
    u64 len = (u64)st.st_size;
    for (u16 i = 0; i < eh.phnum; i++) {
        struct phdr_min ph;
        if (sys4(SYS_PREAD64, fd, (i64)&ph, sizeof ph, eh.phoff + (u64)i * sizeof ph)
            != sizeof ph) {
            fail("pread phdr\n", 5);
        }
        if (ph.type == PT_LOAD && ph.vaddr + ph.memsz > len) {
            len = ph.vaddr + ph.memsz;
        }
    }
    // Whole-file exec mmap, file-backed (anon + PROT_EXEC is refused outright).
    char *whole = (char *)sys6(SYS_MMAP, 0, (i64)len, PROT_READ | PROT_EXEC,
                               MAP_PRIVATE, fd, 0);
    if (failed((i64)whole)) {
        fail("whole-file exec mmap\n", 6);
    }
    char *page = (char *)sys6(SYS_MMAP, (i64)whole, 0x1000, PROT_READ | PROT_EXEC,
                              MAP_FIXED | MAP_PRIVATE, fd, 0);
    if ((u64)page != (u64)whole) {
        fail("fixed remap\n", 7);
    }
    puts_raw("fixed_remap=1\n");
    if (sys3(SYS_MPROTECT, (i64)whole, 0x1000, PROT_READ | PROT_EXEC) != 0) {
        fail("exec mprotect\n", 8);
    }
    puts_raw("exec_mprotect=1\n");
    return 0;
}
