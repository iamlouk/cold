// A 4 KiB guest request inside a 16 KiB host page must not disturb the
// neighbouring guest pages in that host page: the host works in 16 KiB pages,
// so cold only touches a host page the request fully covers (or, for mprotect,
// when granting permissions). Before that rule, `mprotect(PROT_READ)` on one
// inner page stripped the write bit from the whole host page (write to the
// first page SIGBUSed, exit 138) and `munmap` of one inner page unmapped the
// whole host page (write to the last page SIGBUSed, exit 139).
#include "guest.h"

int guest_main(u64 *stack) {
    (void)stack;
    // 64 KiB = four host pages; the requests below hit the first one.
    char *p = mmap_anon(0x10000);
    if (failed((i64)p)) {
        fail("mmap\n", 1);
    }
    for (u64 i = 0; i < 0x10000; i += 0x1000) {
        ((volatile char *)p)[i] = 1;
    }

    // Read-only on one inner guest page. The host page it shares with p[0] must
    // keep its write bit, so the write below must succeed (on Linux p[0] is a
    // different guest page and stays writable too).
    if (sys3(SYS_MPROTECT, (i64)(p + 0x1000), 0x1000, PROT_READ) != 0) {
        fail("mprotect\n", 2);
    }
    ((volatile char *)p)[0] = 2;

    // Unmap one inner guest page. The neighbour p[0x3000] shares its host page
    // and must stay mapped, so this write must succeed.
    if (sys2(SYS_MUNMAP, (i64)(p + 0x2000), 0x1000) != 0) {
        fail("munmap\n", 3);
    }
    ((volatile char *)p)[0x3000] = 3;
    // The unmapped page itself is gone, as on Linux: a write there is EFAULT.
    if (sys3(SYS_WRITE, 1, (i64)(p + 0x2000), 1) != -EFAULT) {
        fail("unmapped write\n", 4);
    }
    puts_raw("pageshare\n");
    return 0;
}
