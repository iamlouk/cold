// The syscalls glibc's startup path needs that cold answers itself rather than
// forwarding: `rseq`, `madvise` and `mprotect`.
//
// `rseq` is the one that has to succeed. glibc 2.36 registers a restartable
// sequence area from every new thread and treats `ENOSYS` as a fatal error
// ("rseq registration failed"), not as "not available", so a loader that does
// not implement it cannot start a thread at all. cold has no sequences to
// restart, so it accepts the registration and never touches the area.
//
// `madvise` is forwarded to the host, but the advice numbers differ between
// Linux and Darwin — `MADV_FREE` is 8 on Linux and 5 on Darwin — so a
// pass-through would silently turn one into the other. The unknown-advice case
// is checked too: Linux answers `EINVAL`, and so must cold.
//
// `mprotect` is where the two page sizes meet. The guest's page is 4 KiB and
// this host's is 16 KiB, and Darwin's `mprotect` refuses a range that is not a
// whole number of host pages starting on one. A guest that protects a single
// 4 KiB page — which is exactly what a libc does for a thread's guard page —
// would get `EINVAL` from a pass-through. cold rounds out to host pages, so the
// sub-host-page range below has to succeed.
//
// The length is rounded up to whole guest pages first, which is Linux's own
// order, so the range cold compares against the host's is the range Linux would
// have protected. That is what decides whether the round-out is announced: a
// 16383-byte range at a host-page boundary is exactly one host page and must not
// warn. A zero length is a no-op and a wrapping one is `ENOMEM`, both as Linux
// has them.
#include "guest.h"

#define SYS_RSEQ 293
#define SYS_MADVISE 233

#define MADV_NORMAL 0
#define MADV_DONTNEED 4
#define MADV_FREE 8

// `struct rseq`: the kernel's 32-byte area, which cold never reads. The
// alignment is part of the ABI — the kernel refuses an area that is not
// 32-byte aligned — so the fixture's own area has to be aligned too.
struct rseq_area {
    u32 cpu_id_start;
    u32 cpu_id;
    u64 rseq_cs;
    u32 flags;
    u32 padding[3];
};

static struct rseq_area area __attribute__((aligned(32)));

int guest_main(u64 *stack) {
    (void)stack;

    // `rseq(area, sizeof area, 0)`. A non-zero result is fatal for glibc, so it
    // is fatal here too.
    i64 r = sys3(SYS_RSEQ, &area, sizeof area, 0);
    if (r != 0) {
        fail("rseq\n", 1);
    }

    // The argument checks are Linux's, and a guest uses them to decide whether
    // the kernel really has rseq: answering 0 to a malformed call would tell it
    // yes. A flag Linux does not define, a length that is not the struct's, an
    // area that is not 32-byte aligned, and no area at all are all `EINVAL`.
    if (sys3(SYS_RSEQ, &area, sizeof area, 2) != -EINVAL) {
        fail("rseq bad flags\n", 14);
    }
    if (sys3(SYS_RSEQ, &area, 16, 0) != -EINVAL) {
        fail("rseq bad size\n", 15);
    }
    if (sys3(SYS_RSEQ, (char *)&area + 8, sizeof area, 0) != -EINVAL) {
        fail("rseq unaligned\n", 16);
    }
    if (sys3(SYS_RSEQ, 0, sizeof area, 0) != -EINVAL) {
        fail("rseq no area\n", 17);
    }
    // An area the guest never mapped is `EFAULT`, not `EINVAL`: the arguments
    // are well formed, the memory is not there.
    if (sys3(SYS_RSEQ, 0x100000000000, sizeof area, 0) != -EFAULT) {
        fail("rseq bad pointer\n", 18);
    }
    // Unregistering names the area it registered and that area's length, and
    // Linux refuses anything else. cold tracks neither, so the length is the
    // half of the check it can make: the struct's own length is the unregister
    // glibc would make, and a call that names no length is malformed.
    if (sys3(SYS_RSEQ, &area, sizeof area, 1) != 0) {
        fail("rseq unregister\n", 19);
    }
    if (sys3(SYS_RSEQ, 0, 0, 1) != -EINVAL) {
        fail("rseq unregister without a length\n", 20);
    }
    // Registering again after unregistering, so the rest of the fixture runs
    // with the area glibc would have.
    if (sys3(SYS_RSEQ, &area, sizeof area, 0) != 0) {
        fail("rseq re-register\n", 21);
    }

    // A page of our own, so `madvise` has something real to act on.
    void *page = mmap_anon(4096);
    if (failed((i64)page)) {
        fail("mmap\n", 2);
    }
    *(volatile u64 *)page = 0x1234;

    if (sys3(SYS_MADVISE, page, 4096, MADV_NORMAL) != 0) {
        fail("madvise normal\n", 3);
    }
    // `MADV_FREE` is the one whose number differs from Darwin's, so it is the
    // one that catches a pass-through.
    if (sys3(SYS_MADVISE, page, 4096, MADV_FREE) != 0) {
        fail("madvise free\n", 4);
    }
    // `MADV_DONTNEED` is the one that actually discards pages, so it is the one
    // that would notice a mapping that was never made.
    if (sys3(SYS_MADVISE, page, 4096, MADV_DONTNEED) != 0) {
        fail("madvise dontneed\n", 5);
    }
    // An advice cold does not know is `EINVAL`, not a silent success.
    if (sys3(SYS_MADVISE, page, 4096, 0x7fff) != -EINVAL) {
        fail("madvise unknown\n", 6);
    }
    // An unaligned address is `EINVAL` on Linux too.
    if (sys3(SYS_MADVISE, (char *)page + 1, 4096, MADV_NORMAL) != -EINVAL) {
        fail("madvise unaligned\n", 7);
    }
    // A range the guest never mapped is `ENOMEM`, which is what stops the advice
    // from reaching cold's own heap: `MADV_FREE` there would let the host
    // reclaim pages the loader is still using.
    if (sys3(SYS_MADVISE, (char *)page + 65536, 4096, MADV_FREE) != -ENOMEM) {
        fail("madvise unmapped\n", 8);
    }

    // `mprotect` on one 4 KiB page that is not on a 16 KiB boundary. The host
    // page is the smallest unit it will protect, so cold rounds the range out;
    // forwarding it unchanged is `EINVAL` from Darwin and this is the check that
    // notices. `page` itself is host-page-aligned, so `page + 4096` is the
    // smallest misaligned-but-valid range there is. Rounding out means guest
    // pages the guest did not name take the protection too, which is a real
    // difference from Linux, so cold warns about it — the test asserts the
    // warning, and this is the call that produces it.
    char *half = (char *)page + 4096;
    if (sys3(SYS_MPROTECT, half, 4096, PROT_READ) != 0) {
        fail("mprotect read\n", 9);
    }
    // Still readable, which is the point of asking for `PROT_READ`.
    if (*(volatile u64 *)half != 0) {
        fail("mprotect read value\n", 10);
    }
    // And writable again, so the round-out did not leave the page read-only.
    if (sys3(SYS_MPROTECT, half, 4096, PROT_READ | PROT_WRITE) != 0) {
        fail("mprotect rw\n", 11);
    }
    *(volatile u64 *)half = 0x5678;
    if (*(volatile u64 *)half != 0x5678) {
        fail("mprotect rw value\n", 12);
    }
    // A start that is not 4 KiB-aligned is `EINVAL` on Linux, and cold checks
    // the guest's page size rather than the host's.
    if (sys3(SYS_MPROTECT, half + 1, 4096, PROT_READ) != -EINVAL) {
        fail("mprotect unaligned\n", 13);
    }
    // A length that wraps the address space is `ENOMEM`, which is what Linux's
    // `do_mprotect_pkey` answers once the rounded range wraps — not `EINVAL`.
    // This is also the call that used to panic the loader: the host range
    // arithmetic overflowed before the host ever saw it.
    if (sys3(SYS_MPROTECT, page, 0xFFFFFFFFFFFFF000, PROT_READ) != -ENOMEM) {
        fail("mprotect wrapping length\n", 22);
    }
    // A length that is not a whole number of guest pages is rounded up to one,
    // as Linux does, so the range cold compares against the host's is the
    // rounded one. Here the rounded range is exactly one host page, so nothing
    // is widened and there is no warning — the lit test asserts its absence.
    if (sys3(SYS_MPROTECT, page, 16383, PROT_READ | PROT_WRITE) != 0) {
        fail("mprotect rounded length\n", 23);
    }
    // A zero length is a no-op on Linux, not an error.
    if (sys3(SYS_MPROTECT, page, 0, PROT_READ) != 0) {
        fail("mprotect zero length\n", 24);
    }
    // And so is a zero-length `munmap`.
    if (sys2(SYS_MUNMAP, page, 0) != 0) {
        fail("munmap zero length\n", 25);
    }

    // `wait4` with no children is `ECHILD`, not a block. cold has no `fork`, so
    // this is the only case a guest can reach — but it is the one that proves
    // the call reaches the host rather than being stubbed to 0.
    int status = 0;
    if (sys_wait4(-1, &status, 0, 0) != -10) {
        fail("wait4 with no children\n", 26);
    }
    // An option bit neither system defines is `EINVAL`. `WCONTINUED` is the one
    // that differs between the two (8 on Linux, 0x10 on Darwin), so it is mapped
    // by name — but with no child to wait for, both spellings answer `ECHILD`,
    // so that mapping is not observable here.
    if (sys_wait4(-1, &status, 0x40, 0) != -22) {
        fail("wait4 bad option\n", 27);
    }

    puts_raw("syscalls\n");
    exit_group(0);
    return 0;
}
