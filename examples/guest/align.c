// A read-only section aligned to a whole ELF page. The linker sizes each bucket by
// measuring from the bucket's start and then places sections by measuring from
// the bucket's absolute address; those two agree only if the bucket base is a
// multiple of every alignment inside it. When it is not, the section is placed
// past the end of the range sized for it and lands outside the PT_LOAD.
#include "guest.h"

static const char msg[] __attribute__((aligned(4096), used)) = "ok\n";

int guest_main(u64 *stack) {
    (void)stack;
    write_fd(1, msg, 3);
    exit_group(0);
    return 0;
}
