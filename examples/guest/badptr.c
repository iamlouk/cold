// getrandom() with a pointer outside every guest mapping must return -EFAULT
// instead of faulting inside the loader's signal handler. Exits 7 if the errno is
// exactly -EFAULT and 8 if it is anything else, so the test pins the errno rather
// than only "did not crash".
#include "guest.h"

#define SYS_GETRANDOM 278

int guest_main(u64 *stack) {
    (void)stack;
    i64 r = sys2(SYS_GETRANDOM, 0x1000, 16);
    exit_group(r == -EFAULT ? 7 : 8);
    return 0;
}
