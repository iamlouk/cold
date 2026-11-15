// A guest that asks for executable memory, which cold refuses.
//
// cold rewrites guest instructions at load time — `svc` -> `brk` and `mrs` ->
// `adrp` — and the `brk` immediate is the only thing that tells a syscall trap
// from a guest's own `brk`. Code that appears after the loader has run would
// escape both rewrites, so `mmap` and `mprotect` answer `EPERM` and print a
// warning instead of half-supporting a JIT.
//
// The last two cases are the control: a mapping without `PROT_EXEC` still works,
// so the test cannot pass by refusing everything.
#include "guest.h"

int guest_main(u64 *stack) {
    (void)stack;

    i64 r = sys6(SYS_MMAP, 0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (r != -EPERM) {
        fail("mmap not refused\n", 1);
    }

    // A plain RW mapping still works, and is what the next case protects.
    void *rw = mmap_anon(4096);
    if (failed((i64)rw)) {
        fail("rw mmap\n", 2);
    }

    if (sys3(SYS_MPROTECT, rw, 4096, PROT_READ | PROT_EXEC) != -EPERM) {
        fail("mprotect not refused\n", 3);
    }
    // And a protection change that does not add PROT_EXEC still succeeds.
    if (sys3(SYS_MPROTECT, rw, 4096, PROT_READ) != 0) {
        fail("rw mprotect\n", 4);
    }

    puts_raw("refused\n");
    exit_group(0);
    return 0;
}
