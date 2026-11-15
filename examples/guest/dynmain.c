// A dynamically linked executable: the call to `foo` goes through the PLT, so
// the loader must resolve the symbol from libfoo.so and patch the GOT before
// running.
#include "guest.h"

extern int foo(void);

int guest_main(u64 *stack) {
    (void)stack;
    exit_group(foo());
    return 0;
}
