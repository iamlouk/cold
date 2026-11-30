// The smallest possible static guest: the loader-timing floor. bench.sh times
// `cold run` on this end to end.
#include "guest.h"

int guest_main(u64 *stack) {
    (void)stack;
    exit_group(0);
    return 0;
}
