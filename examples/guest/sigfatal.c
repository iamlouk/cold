// A guest that dies from a signal it raised itself, with no handler installed.
//
// The exit code is `128 + the *Darwin* signal number`, because cold is a host
// process reporting to a host shell: SIGUSR1 is 10 on Linux and 30 on Darwin, so
// this exits 158, not 138. The test pins that, so the convention cannot drift.
//
// `tgkill` takes a tgid and a tid, and both are the main thread's tid here — the
// process id. Passing `gettid` for the tgid as well would be `tgkill(1, 1, ...)`
// on a real kernel, which is `EINVAL`; cold ignores the tgid, so the fixture has
// to be right on its own.
#include "guest.h"

int guest_main(u64 *stack) {
    (void)stack;
    tgkill(sys_getpid(), sys_gettid(), SIGUSR1);
    // Not reached: the signal's default action is to die.
    exit_group(0);
    return 0;
}
