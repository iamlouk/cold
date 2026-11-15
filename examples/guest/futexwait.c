// A thread blocks in FUTEX_WAIT and the main thread wakes it.
//
// The waiter uses a *timeout* rather than an infinite wait. A broken wake then
// returns ETIMEDOUT and names itself, instead of hanging the suite until lit's
// timeout — and a stub that returned 0 from every futex op would pass a "did the
// call return" check, so the wake's *count* is what is asserted: 1 when a waiter
// is there, 0 when the table is empty.
#include "guest.h"

static u32 word;
static volatile u32 slept;   // set by the waiter just before it calls futex_wait
static volatile u32 woke;    // set by the waiter after futex_wait returns
static u32 child_tid;
static u64 stack[GUEST_STACK_WORDS] __attribute__((aligned(16)));

static void child(void *arg) {
    (void)arg;
    publish(&slept, 1);
    struct timespec ts = futex_deadline(WAIT_SECONDS);
    i64 r = futex_wait_timeout(&word, 0, &ts);
    if (r != 0) {
        fail("wait was not woken\n", 1);
    }
    publish(&woke, 1);
    thread_exit(0);
}

int guest_main(u64 *sp) {
    (void)sp;
    i64 tid = clone_thread(stack + GUEST_STACK_WORDS, &child_tid, &child_tid, child, 0);
    if (tid < 0) {
        fail("clone failed\n", 2);
    }
    if (wait_nonzero(&slept) != 0) {
        fail("child never started\n", 3);
    }
    // The child is in futex_wait now. A wake with nothing to wake must report 0,
    // which is how the test tells a real table from a stub that always says 1.
    if (wake_until(&word, 1) != 1) {
        fail("wake did not find the waiter\n", 4);
    }
    if (wait_nonzero(&woke) != 0) {
        fail("waiter was not woken\n", 5);
    }
    // And now the table is empty again.
    if (futex_wake(&word, 1) != 0) {
        fail("wake found a waiter that had left\n", 6);
    }
    exit_group(0);
    return 0;
}
