// The payoff: `pthread_join`'s wait. A thread exits, CLONE_CHILD_CLEARTID clears
// its tid word and futex-wakes it, and the joiner sleeps until then.
//
// The naive version of this test cannot fail. `pthread_join` retries on EAGAIN,
// so a joiner that never sleeps at all still sees the cleared word and returns —
// which is exactly what cold did before the futex table existed. So the joiner
// waits with a *timeout* and insists on being woken: a broken clear-on-exit wake
// returns ETIMEDOUT and names itself.
//
// The child sleeps after `go` so the parent has time to get into `futex_wait`.
// A sleep, not a spin: the parent needs the core more than the child does.
#include "guest.h"

static u32 child_tid;
static volatile u32 child_ran;
static volatile u32 go;
static u64 stack[GUEST_STACK_WORDS] __attribute__((aligned(16)));

static void child(void *arg) {
    (void)arg;
    publish(&child_ran, 1);
    if (wait_nonzero(&go) != 0) {
        fail("child never got go\n", 6);
    }
    // Long enough that the parent's syscall path finishes first by orders of
    // magnitude, short enough not to slow the suite down.
    sleep_ms(20);
    thread_exit(0);
}

int guest_main(u64 *sp) {
    (void)sp;
    i64 tid = clone_thread(stack + GUEST_STACK_WORDS, &child_tid, &child_tid, child, 0);
    if (tid < 0) {
        fail("clone failed\n", 1);
    }
    if (wait_nonzero(&child_ran) != 0) {
        fail("child never ran\n", 2);
    }
    // `CLONE_CHILD_SETTID` is written by the kernel before `clone` returns, so
    // this is a check rather than a wait.
    if (child_tid == 0) {
        fail("tid was never published\n", 3);
    }
    publish(&go, 1);

    struct timespec ts = futex_deadline(WAIT_SECONDS);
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
