// FUTEX_WAIT_BITSET and FUTEX_WAKE_BITSET only match waiters whose bitset
// intersects the wake's. glibc uses this to wake one class of waiter on a word
// without disturbing the others.
#include "guest.h"

static u32 word;
static volatile u32 slept;
static volatile u32 woke;
static u32 child_tid;
static u64 stack[4096] __attribute__((aligned(16)));

static void child(void *arg) {
    (void)arg;
    publish(&slept, 1);
    // WAIT_BITSET takes an *absolute* timeout, so this is a deadline, not a
    // duration. It is not the safety net here: cold's `clock_gettime` ignores
    // the clock id, so a monotonic deadline never fires. The parent's bounded
    // `wait_nonzero(&woke)` is what turns a broken wake into a named failure.
    struct timespec ts = futex_deadline_abs(WAIT_SECONDS);
    i64 r = futex_wait_bitset(&word, 0, &ts, 0x2);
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
    // A bitset that does not intersect must not wake it.
    if (futex_wake_bitset(&word, 1, 0x1) != 0) {
        fail("woke a waiter whose bitset did not match\n", 4);
    }
    if (woke != 0) {
        fail("waiter woke early\n", 5);
    }
    // The matching bitset does. Retried, because the child publishes `slept` and
    // *then* sleeps, so a wake that arrives in between finds nothing.
    i64 n = 0;
    for (int i = 0; i < WAKE_RETRIES; i++) {
        n = futex_wake_bitset(&word, 1, 0x2);
        if (n == 1) {
            break;
        }
        sleep_ms(1);
    }
    if (n != 1) {
        fail("matching bitset did not wake\n", 6);
    }
    if (wait_nonzero(&woke) != 0) {
        fail("waiter was not woken\n", 7);
    }
    // A zero bitset can never be woken, so the wait is refused up front.
    struct timespec ts = futex_deadline(0);
    i64 r = futex_wait_bitset(&word, 0, &ts, 0);
    if (!failed(r) || err(r) != EINVAL) {
        fail("zero bitset should be EINVAL\n", 8);
    }
    exit_group(0);
    return 0;
}
