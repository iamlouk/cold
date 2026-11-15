// The image `execpipe.c` execs with a pipe on a descriptor that is not one of
// the standard three. It writes one known line there, so the parent can prove
// the descriptor survived the exec rather than being re-seeded from the host's
// 0/1/2.
#include "guest.h"

#define PIPE_FD 7

int guest_main(u64 *stack) {
    (void)stack;
    write_fd(PIPE_FD, "through the pipe\n", 17);
    exit_group(0);
    return 0;
}
