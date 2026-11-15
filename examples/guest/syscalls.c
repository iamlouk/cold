// The syscalls glibc's startup path needs that cold answers itself rather than
// forwarding: `rseq` and `madvise`.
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
#include "guest.h"

#define SYS_RSEQ 293
#define SYS_MADVISE 233

#define MADV_NORMAL 0
#define MADV_DONTNEED 4
#define MADV_FREE 8

// `struct rseq`: the kernel's 32-byte area, which cold never reads.
struct rseq_area {
    u32 cpu_id_start;
    u32 cpu_id;
    u64 rseq_cs;
    u32 flags;
    u32 padding[3];
};

static struct rseq_area area;

int guest_main(u64 *stack) {
    (void)stack;

    // `rseq(area, sizeof area, 0)`. A non-zero result is fatal for glibc, so it
    // is fatal here too.
    i64 r = sys3(SYS_RSEQ, &area, sizeof area, 0);
    if (r != 0) {
        fail("rseq\n", 1);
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
    // An advice cold does not know is `EINVAL`, not a silent success.
    if (sys3(SYS_MADVISE, page, 4096, 0x7fff) != -EINVAL) {
        fail("madvise unknown\n", 5);
    }
    // An unaligned address is `EINVAL` on Linux too.
    if (sys3(SYS_MADVISE, (char *)page + 1, 4096, MADV_NORMAL) != -EINVAL) {
        fail("madvise unaligned\n", 6);
    }

    puts_raw("syscalls\n");
    exit_group(0);
    return 0;
}
