// The linker's relocation smoke test: a call (CALL26), a pointer to a pointer
// (ADR_PREL_PG_HI21 + ADD_ABS_LO12_NC, then an ABS64 that becomes RELATIVE at
// load time), and a `.data` value. Prints "ok\n" and exits 42.
#include "guest.h"

// `volatile` and `noinline` are load-bearing: without them -O1 folds `*ptr` to
// 1234 and inlines `helper`, and the ABS64 and CALL26 relocations this fixture
// exists to exercise never reach the object file.
static u64 value = 1234;
static u64 *volatile ptr = &value;

__attribute__((noinline)) static u64 helper(void) { return 100; }

int guest_main(u64 *stack) {
    (void)stack;
    u64 sum = 0;
    for (u64 i = 1; i <= 100; i++) {
        sum += i;
    }
    sum += helper();
    sum += *ptr;
    puts_raw("ok\n");
    exit_group(42);
    return (int)sum;
}
