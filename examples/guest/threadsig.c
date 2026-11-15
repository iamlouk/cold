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
// The child sets `ready` before it waits, because a signal that arrives while the
// target is still inside `pthread_create` has no guest context to rewrite and is
// parked until that thread's next trap — which a thread spinning in guest code
// never makes. A real guest synchronises the same way.
#include "guest.h"

#define CHILD_STACK_SIZE 65536
#define CHILD_SPIN (0xFFFFUL << 16)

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
    ready = 1;
    // Wait for the handler. Bounded, so a regression reports itself instead of
    // hanging the suite; the bound is longer than the parent's so the parent is
    // the one that gives up.
    for (u64 i = 0; i < CHILD_SPIN; i++) {
        if (seen != 0) {
            break;
        }
    }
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
