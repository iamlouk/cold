// A Linux process always has a thread pointer, even when no module carries a
// PT_TLS: libc reaches errno through it at a negative offset (musl's
// __errno_location is `TP - 0xa4`). This guest checks that the loader installed
// one, that it is page-aligned (the `adrp` rewrite depends on that), and that the
// errno slot below it is writable.
#include "guest.h"

int guest_main(u64 *stack) {
    (void)stack;
    u64 tp;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tp));
    if (tp == 0) {
        exit_group(1);
    }
    if ((tp & 0xfff) != 0) {
        exit_group(2);
    }
    volatile u32 *errno_slot = (volatile u32 *)(tp - 0xa4);
    *errno_slot = 42;
    if (*errno_slot != 42) {
        exit_group(3);
    }
    exit_group(0);
    return 0;
}
