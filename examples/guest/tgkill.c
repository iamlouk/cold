// `tgkill`'s tid arithmetic, including the case that used to be broken.
//
// Linux gives the main thread the process id as its tid, so
// `tgkill(getpid(), getpid(), sig)` is the canonical way for a guest to signal
// itself. cold used to number the main thread 1, so that call missed the thread
// map and answered `ESRCH` — a regression this fixture pins.
#include "guest.h"

#define NSIG 64

static volatile u32 seen;

static void handler(int sig) {
    (void)sig;
    seen = 1;
}

int guest_main(u64 *stack) {
    (void)stack;

    struct kernel_sigaction act;
    act.handler = handler;
    act.flags = 0;
    act.restorer = NULL;
    act.mask = 0;
    if (failed(rt_sigaction(SIGUSR1, &act, NULL))) {
        fail("sigaction\n", 1);
    }

    i64 pid = sys_getpid();
    i64 tid = sys_gettid();

    // 1. tgkill(getpid(), getpid(), SIGUSR1) must reach this thread.
    if (failed(tgkill(pid, pid, SIGUSR1))) {
        fail("self tgkill\n", 2);
    }
    if (seen != 1) {
        fail("self signal lost\n", 3);
    }

    // 2. A tid that names no thread is `ESRCH`.
    if (tgkill(pid, 999, SIGUSR1) != -ESRCH) {
        fail("bad tid\n", 4);
    }

    // 3. Signal 0 is an existence check, not a delivery.
    if (tgkill(pid, tid, 0) != 0) {
        fail("signal 0\n", 5);
    }

    // 4. A signal number past `NSIG` is `EINVAL`, not a shifted bit.
    if (tgkill(pid, tid, NSIG + 1) != -EINVAL) {
        fail("bad signal\n", 6);
    }

    // 5. `gettid` and `getpid` agree for the main thread, which is what a guest
    //    uses to tell whether it is the main thread.
    if (tid != pid) {
        fail("tid != pid\n", 7);
    }

    puts_raw("tid\n");
    exit_group(0);
    return 0;
}
