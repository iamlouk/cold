// A guest that signals another one of its own threads.
//
// `tgkill` with a tid that is not the caller's cannot be delivered locally: the
// caller has no interrupted context for the target. cold hands the signal to the
// host thread instead, whose `guest_signal_handler` builds the frame exactly as it
// does for a signal from outside the process.
//
// The handler records its own tid, and the parent compares that against the tid
// `clone` returned. Without that the test would pass even if the signal were
// delivered to the parent, which is the bug it exists to catch.
//
// The child publishes `ready` before it spins, because a signal that arrives while
// the target is still inside `pthread_create` has no guest context to rewrite and
// is parked until that thread's next trap. The spin is what keeps the child in
// guest code, where the signal *can* be delivered — a futex wait would be a
// syscall, and the signal would wait for the trap to return. A real guest
// synchronises the same way.
#include "guest.h"

#define CHILD_STACK_SIZE 65536
// The child spins until the signal arrives. Long enough for the parent's
// `tgkill` to be delivered on a loaded machine, short enough that a lost signal
// is a named failure in half a second rather than a hang.
#define CHILD_SPIN_MS 500

static volatile u32 parent_tid;
static volatile u32 child_tid;
static volatile u32 kid;
static volatile u32 ready;
static volatile u32 seen;
static volatile u32 handler_tid;

// A plain C function works as a handler: cold sets `lr` to its restorer stub, so
// the handler's `ret` lands there and `rt_sigreturn` restores the machine.
static void handler(int sig) {
    (void)sig;
    seen = 1;
    handler_tid = (u32)sys_gettid();
}

static void child(void *arg) {
    (void)arg;
    publish(&ready, 1);
    // The parent is the one that reports: it knows whether the handler ran and
    // on which thread. The spin's own timeout only bounds how long the child
    // waits before giving up and exiting.
    (void)spin_until(&seen, CHILD_SPIN_MS);
    thread_exit(0);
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

    void *base = mmap_anon(CHILD_STACK_SIZE);
    if (failed((i64)base)) {
        fail("mmap\n", 2);
    }
    i64 tid = clone_thread((char *)base + CHILD_STACK_SIZE, (u32 *)&parent_tid,
                           (u32 *)&child_tid, child, NULL);
    if (failed(tid)) {
        fail("clone\n", 3);
    }
    kid = (u32)tid;

    // Wait until the child is running guest code, then signal it.
    if (wait_nonzero(&ready) != 0) {
        fail("never started\n", 4);
    }
    // tgkill(getpid(), child_tid, SIGUSR1). The tgid is the process id and the tid
    // is the thread's, which is what a real kernel requires: passing the tid as
    // the tgid too would be `EINVAL` there.
    if (failed(tgkill(sys_getpid(), child_tid, SIGUSR1))) {
        fail("tgkill\n", 5);
    }

    if (wait_zero(&child_tid) != 0) {
        fail("stuck\n", 6);
    }
    if (seen == 0) {
        fail("missed\n", 7);
    }
    if (handler_tid != kid) {
        fail("wrong thread\n", 8);
    }

    puts_raw("signalled\n");
    exit_group(0);
    return 0;
}
