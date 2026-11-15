// A crash on a worker thread kills the process, the way it does on Linux.
//
// A guest thread is a host thread, and cold's crash handler jumps back to the
// frame that called the guest. On a worker there is no such frame that leads to
// the report, so the jump would end only that thread and leave the process
// running with one fewer worker — a guest that would have died on Linux keeps
// going here.
//
// The main thread waits for the crash with a bounded futex wait, so a loader that
// survives it prints a line and exits 0 rather than hanging the suite.
#include "guest.h"

static volatile u32 about_to_crash;
static u64 stack[4096] __attribute__((aligned(16)));

static void child(void *arg) {
    (void)arg;
    publish(&about_to_crash, 1);
    // A null dereference: SIGSEGV, so the process's status is 139 if the crash
    // is fatal. Offset 8 rather than 0 because a fault at address 0 is the one
    // case a loader might special-case.
    *(volatile u64 *)8 = 0;
    thread_exit(0);
}

int guest_main(u64 *sp) {
    (void)sp;
    i64 tid = clone_thread(stack + 4096, NULL, NULL, child, NULL);
    if (failed(tid)) {
        fail("clone\n", 1);
    }
    if (wait_nonzero(&about_to_crash) != 0) {
        fail("child never ran\n", 2);
    }
    // The child is about to fault. If the process survives it, this returns and
    // the fixture says so by name.
    static u32 never;
    struct timespec ts = futex_deadline(1);
    futex_wait_timeout(&never, 0, &ts);
    puts_raw("survived the crash\n");
    exit_group(0);
    return 0;
}
