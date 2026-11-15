// A number that is not a Linux syscall at all. Unlike a syscall Darwin has no
// equivalent for, which answers `ENOSYS`, this is a gap in cold and aborts.
#include "guest.h"

int guest_main(u64 *stack) {
    (void)stack;
    i64 r = sys0(9999);
    exit_group(r == -ENOSYS ? 0 : 1);
    return 0;
}
