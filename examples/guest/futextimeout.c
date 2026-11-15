// FUTEX_WAIT's relative timeout returns ETIMEDOUT, a zero timeout returns
// immediately, and a timespec with tv_nsec >= 1e9 is EINVAL.
//
// A test of a timeout has an awkward failure mode: if the timeout is ignored the
// waiter sleeps forever and the suite hangs instead of reporting. So a second
// thread wakes the word after 300 ms. A working timeout returns ETIMEDOUT long
// before that; a broken one returns 0 and the fixture says so by name.
#include "guest.h"

static u32 word;
static u32 child_tid;
static u64 stack[GUEST_STACK_WORDS] __attribute__((aligned(16)));

static void child(void *arg) {
    (void)arg;
    sleep_ms(300);
    futex_wake(&word, 1);
    thread_exit(0);
}

int guest_main(u64 *sp) {
    (void)sp;
    i64 tid = clone_thread(stack + GUEST_STACK_WORDS, &child_tid, &child_tid, child, 0);
    if (tid < 0) {
        fail("clone failed\n", 1);
    }

    // 20 ms, against a waker that arrives at 300 ms.
    struct timespec ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 20 * 1000 * 1000;
    i64 r = futex_wait_timeout(&word, 0, &ts);
    if (r == 0) {
        fail("timeout was ignored\n", 2);
    }
    if (!failed(r) || err(r) != ETIMEDOUT) {
        fail("expected ETIMEDOUT\n", 3);
    }

    // A zero timeout is legal and returns immediately.
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    r = futex_wait_timeout(&word, 0, &ts);
    if (!failed(r) || err(r) != ETIMEDOUT) {
        fail("zero timeout should time out\n", 4);
    }

    // A nanosecond field of 1e9 or more is not a valid timespec.
    ts.tv_sec = 0;
    ts.tv_nsec = 1000000000;
    r = futex_wait_timeout(&word, 0, &ts);
    if (!failed(r) || err(r) != EINVAL) {
        fail("expected EINVAL\n", 5);
    }
    exit_group(0);
    return 0;
}
