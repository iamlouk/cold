// FUTEX_CMP_REQUEUE is what `pthread_cond_broadcast` uses: wake a few waiters on
// the condition variable's word, move the rest to the mutex's word so they
// contend for the mutex instead of all waking to find it taken.
#include "guest.h"

static u32 cond;
static u32 mutex;
static volatile u32 slept;
static volatile u32 woke;
static u32 child_tid;
static u64 stack[4096] __attribute__((aligned(16)));

static void child(void *arg) {
    (void)arg;
    publish(&slept, 1);
    // Waits on `cond`, but is moved to `mutex` before it is woken. The timeout
    // makes a broken requeue a named failure rather than a hang.
    struct timespec ts = futex_deadline(WAIT_SECONDS);
    i64 r = futex_wait_timeout(&cond, 0, &ts);
    if (r != 0) {
        fail("wait was not woken\n", 1);
    }
    publish(&woke, 1);
    thread_exit(0);
}

int guest_main(u64 *sp) {
    (void)sp;
    i64 tid = clone_thread(stack + 4096, &child_tid, &child_tid, child, 0);
    if (tid < 0) {
        fail("clone failed\n", 2);
    }
    if (wait_nonzero(&slept) != 0) {
        fail("child never started\n", 3);
    }
    // Wake none, move one. The return value is the total affected.
    //
    // Retried, because the child publishes `slept` and *then* sleeps: a requeue
    // that arrives in between finds nothing to move. Real code re-checks the
    // word and retries; the bound is what turns a broken requeue into a named
    // failure instead of a hang.
    i64 n = 0;
    for (int i = 0; i < WAKE_RETRIES; i++) {
        n = futex_cmp_requeue(&cond, 0, 1, &mutex, 0);
        if (n == 1) {
            break;
        }
        sleep_ms(1);
    }
    if (n != 1) {
        fail("requeue moved the wrong count\n", 4);
    }
    // Nothing is left on `cond`...
    if (futex_wake(&cond, 1) != 0) {
        fail("cond still had a waiter\n", 5);
    }
    // ...and the waiter is now on `mutex`.
    if (wake_until(&mutex, 1) != 1) {
        fail("mutex had no waiter\n", 6);
    }
    if (wait_nonzero(&woke) != 0) {
        fail("waiter was not woken\n", 7);
    }
    // A CMP_REQUEUE whose expected value is wrong must be a no-op, not a
    // requeue of waiters that already left.
    if (futex_cmp_requeue(&cond, 0, 1, &mutex, 99) != -EAGAIN) {
        fail("cmp_requeue ignored the value\n", 8);
    }
    exit_group(0);
    return 0;
}
