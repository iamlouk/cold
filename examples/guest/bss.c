// Writes .data and .bss, then exits with their sum, so the test can tell that
// both segments are writable at run time (the loader seals only the R-X one).
#include "guest.h"

// volatile: without it -O1 folds both stores away and the arrays vanish.
static volatile u64 dvar = 1;   // initialised, so it lands in .data, not .bss
static volatile u64 bvar[512];

int guest_main(u64 *stack) {
    (void)stack;
    dvar = 5;
    bvar[0] = 7;
    exit_group((int)(dvar + bvar[0]));
    return 0;
}
