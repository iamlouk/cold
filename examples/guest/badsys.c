// A syscall number cold does not implement: the guest must get -ENOSYS, not a
// dead loader.
#include "guest.h"

int guest_main(u64 *stack) {
    (void)stack;
    i64 r = sys0(9999);
    exit_group(r == -ENOSYS ? 0 : 1);
    return 0;
}
