// `FUTEX_WAKE_OP`: the store on `uaddr2` is unconditional, and the comparison
// gates only the second wake.
//
// Linux's contract, from futex(2):
//
//     oldval = *uaddr2;
//     *uaddr2 = oldval op oparg;
//     futex(uaddr, FUTEX_WAKE, val, 0, 0, 0);
//     if (oldval cmp cmparg)
//         futex(uaddr2, FUTEX_WAKE, val2, 0, 0, 0);
//
// Both halves are easy to get backwards, and both are observable. Gating the
// store on the comparison leaves the word stale for the waiter that was just
// woken to read; taking the wake count from `cmparg` instead of `val2` wakes
// nobody, because `cmparg` is usually 0. glibc's condvar signal is the caller:
// it bumps a group's reference count on `uaddr2` and wakes one waiter there in
// the same syscall.
//
// The comparison's gating of the *wake* is not checked here: proving a waiter
// was left asleep needs a timeout, and the two cases below already fail by name
// on the two mistakes that matter.
#include "guest.h"

static u32 word;  // uaddr: nothing ever waits here
static u32 other; // uaddr2: the word the op rewrites
static volatile u32 slept;
static volatile u32 woke;
static u32 child_tid;
static u64 stack[4096] __attribute__((aligned(16)));

static void child(void *arg) {
    (void)arg;
    publish(&slept, 1);
    // `other` is 1 before this thread starts and the parent's op stores 1, so
    // the word never changes and the wait cannot return EAGAIN.
    struct timespec ts = futex_deadline(WAIT_SECONDS);
    i64 r = futex_wait_timeout(&other, 1, &ts);
    if (r != 0) {
        fail("wait was not woken\n", 1);
    }
    if (other != 1) {
        fail("waiter read a stale word\n", 2);
    }
    publish(&woke, 1);
    thread_exit(0);
}

int guest_main(u64 *sp) {
    (void)sp;

    // 1. The store happens even when the comparison is false. `5 != 0`, so
    //    nothing is woken — but the word still changes, which is what a loader
    //    that gates the store on the comparison gets wrong.
    other = 5;
    i64 n = futex6(&word, FUTEX_WAKE_OP, 0, (void *)0, &other,
                   FUTEX_OP(FUTEX_OP_ADD, 1, FUTEX_OP_CMP_EQ, 0));
    if (n != 0) {
        fail("wake op woke a waiter\n", 3);
    }
    if (other != 6) {
        fail("wake op skipped the store\n", 4);
    }

    // 2. `val2` — the timeout slot — is how many waiters the second wake takes,
    //    and `cmparg` is 0 here, so a loader that confuses the two wakes nobody.
    //    The op stores 1 onto a word that is already 1 and the comparison is
    //    always true, so retrying until the child is asleep cannot change what
    //    the child reads.
    other = 1;
    i64 tid = clone_thread(stack + 4096, &child_tid, &child_tid, child, 0);
    if (tid < 0) {
        fail("clone failed\n", 5);
    }
    if (wait_nonzero(&slept) != 0) {
        fail("child never started\n", 6);
    }
    // Retried, because the child publishes `slept` and *then* sleeps, so a wake
    // that arrives in between finds nothing.
    n = 0;
    for (int i = 0; i < WAKE_RETRIES; i++) {
        n = futex6(&word, FUTEX_WAKE_OP, 0, (void *)1, &other,
                   FUTEX_OP(FUTEX_OP_SET, 1, FUTEX_OP_CMP_GE, 0));
        if (n == 1) {
            break;
        }
        sleep_ms(1);
    }
    if (n != 1) {
        fail("wake op did not wake uaddr2\n", 7);
    }
    if (wait_nonzero(&woke) != 0) {
        fail("waiter was not woken\n", 8);
    }

    puts_raw("futexwakeop\n");
    exit_group(0);
    return 0;
}
