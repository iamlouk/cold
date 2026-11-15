// The payoff: `pthread_join`'s wait. A thread exits, CLONE_CHILD_CLEARTID clears
// its tid word and futex-wakes it, and the joiner sleeps until then.
//
// The naive version of this test cannot fail. `pthread_join` retries on EAGAIN,
// so a joiner that never sleeps at all still sees the cleared word and returns —
// which is exactly what cold did before the futex table existed. So the joiner
// waits with a *timeout* and insists on being woken: a broken clear-on-exit wake
// returns ETIMEDOUT and names itself.
//
// The child spins after `go` so the parent has time to get into `futex_wait`.
// The spin has to be one the compiler cannot delete — an empty loop is removed
// at -O1, and then the child exits before the parent ever sleeps and the test
// proves nothing.
#include "guest.h"

static u32 child_tid;
static volatile u32 child_ran;
static volatile u32 go;
static u64 stack[4096] __attribute__((aligned(16)));

static void child(void *arg) {
    (void)arg;
    child_ran = 1;
    while (go == 0) {
    }
    // Long enough that the parent's syscall path finishes first by orders of
    // magnitude, short enough not to slow the suite down.
    spin_delay(20000000);
    thread_exit(0);
}

int guest_main(u64 *sp) {
    (void)sp;
    i64 tid = clone_thread(stack + 4096, &child_tid, &child_tid, child, 0);
    if (tid < 0) {
        fail("clone failed\n", 1);
    }
    if (wait_nonzero(&child_ran) != 0) {
        fail("child never ran\n", 2);
    }
    if (wait_nonzero(&child_tid) != 0) {
        fail("tid was never published\n", 3);
    }
    go = 1;

    struct timespec ts = futex_deadline(5);
    // The two-phase wait `pthread_join` does, with a deadline so a missing wake
    // is a failure rather than a hang.
    for (int attempt = 0; attempt < 8; attempt++) {
        u32 seen = child_tid;
        if (seen == 0) {
            break;   // already exited; nothing to wait for
        }
        i64 r = futex_wait_timeout(&child_tid, seen, &ts);
        if (r == 0) {
            break;   // woken by the clear-on-exit
        }
        if (!failed(r) || err(r) != EAGAIN) {
            fail("join wait was not woken\n", 4);
        }
    }
    if (child_tid != 0) {
        fail("tid was not cleared\n", 5);
    }
    exit_group(0);
    return 0;
}
