// `exit_group` while a worker spins on `getpid`, which cold answers inline in
// the trap handler: the worker must die at its next trap (the process-global
// exiting flag checked there), so cold exits promptly instead of hanging until
// the lit timeout.
#include "guest.h"

static volatile u32 started;

static void worker(void *arg) {
    (void)arg;
    publish(&started, 1);
    for (;;) {
        sys_getpid();
    }
}

int guest_main(u64 *stack) {
    (void)stack;
    void *base = mmap_anon(GUEST_STACK_SIZE);
    if (failed((i64)base)) {
        fail("mmap\n", 1);
    }
    i64 tid = clone_thread((char *)base + GUEST_STACK_SIZE, NULL, NULL, worker, NULL);
    if (failed(tid)) {
        fail("clone\n", 2);
    }
    if (wait_nonzero(&started) != 0) {
        fail("worker never started\n", 3);
    }
    puts_raw("exitrace\n");
    exit_group(0);
    return 0;
}
