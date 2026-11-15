// Calls an ifunc that lives in another image, through the PLT and through a
// data pointer. Storing the resolver's own address would make both return it.
#include "guest.h"

extern int pick(void);

// A GLOB_DAT against an ifunc: the loader has to call the resolver for this
// slot too, not just for the PLT one.
int (*pick_ptr)(void) = pick;

int guest_main(u64 *stack) {
    (void)stack;
    int direct = pick();
    int viaptr = pick_ptr();
    exit_group(direct == 7 && viaptr == 7 ? 0 : 1);
    return 0;
}
