// MAP_FIXED over part of a host page: the request names only some of the 4 KiB
// guest pages inside one 16 KiB host page, so the loader must leave that host
// page alone — remapping it would take away the parts the request does not name
// (the same rule as the native backend's `map_fixed`, where a partially covered
// host page is skipped only when the uncovered remainder is mapped).
//
// The old contents surviving is the assertion: a loader that remapped the whole
// host page would have zeroed the neighbouring word.
#include "guest.h"

static const u64 SENTINEL = 0x1122334455667788;

int guest_main(u64 *stack) {
    (void)stack;
    // Two guest pages, which one 16 KiB host page covers.
    char *p = mmap_anon(0x8000);
    if (failed((i64)p)) {
        fail("mmap\n", 1);
    }
    volatile u64 *word = (volatile u64 *)(p + 0x1000);
    *word = SENTINEL;
    // MAP_FIXED one guest page in: partially covers the host page at p.
    char *q = (char *)sys6(SYS_MMAP, (u64)(p + 0x1000), 0x1000, PROT_READ | PROT_WRITE,
                           MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if ((u64)q != (u64)(p + 0x1000)) {
        fail("fixed addr\n", 2);
    }
    if (*word != SENTINEL) {
        fail("partial host page clobbered\n", 3);
    }
    puts_raw("partialfix\n");
    return 0;
}
