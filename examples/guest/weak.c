// A weak definition of `answer` here, a strong one in weaklib.c: the strong one
// must win regardless of link order.
#include "guest.h"

__attribute__((weak)) int answer(void) { return 1; }

int guest_main(u64 *stack) {
    (void)stack;
    exit_group(answer());
    return 0;
}
