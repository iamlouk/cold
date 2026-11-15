// A guest that executes its own `brk #0`: the loader must report it as a guest
// trap (exit 126), not treat it as an intercepted syscall.
#include "guest.h"

int guest_main(u64 *stack) {
    (void)stack;
    __asm__ volatile("brk #0");
    exit_group(0);
    return 0;
}
