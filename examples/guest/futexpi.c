// The PI futex ops, run as their non-PI equivalents.
//
// cold has no kernel-side lock, so there is no priority inheritance to do.
// TRYLOCK_PI is a plain trylock (0 when the word is free, EAGAIN when held),
// UNLOCK_PI clears the word and wakes one waiter, and LOCK_PI acquires only a
// free word — a contended one is ENOSYS, the answer a kernel without PI
// support gives, never a lock the caller does not hold. The PI requeue forms
// are ENOSYS, like their non-PI counterparts. Each op warns once per call site.
#include "guest.h"

static u32 lock_word;

int guest_main(u64 *sp) {
    (void)sp;
    i64 tid = sys_gettid();

    // TRYLOCK_PI on a free word: acquired, and the word holds our tid.
    i64 r = futex6(&lock_word, FUTEX_TRYLOCK_PI, 0, 0, 0, 0);
    if (r != 0) {
        fail("trylock_pi did not acquire\n", 1);
    }
    if (lock_word != (u32)tid) {
        fail("word does not hold the tid\n", 2);
    }
    // Again, with the private flag set (cold has one address space, so the
    // flag is accepted and ignored): held, so EAGAIN — Linux's TRYLOCK_PI answer.
    r = futex6(&lock_word, FUTEX_TRYLOCK_PI | FUTEX_PRIVATE_FLAG, 0, 0, 0, 0);
    if (!failed(r) || err(r) != EAGAIN) {
        fail("trylock_pi on held word not EAGAIN\n", 3);
    }
    // LOCK_PI on the held word: ENOSYS rather than a lock we do not hold.
    r = futex6(&lock_word, FUTEX_LOCK_PI, 0, 0, 0, 0);
    if (!failed(r) || err(r) != ENOSYS) {
        fail("lock_pi on held word not ENOSYS\n", 4);
    }
    // UNLOCK_PI: clears the word, wakes one (nobody is waiting), returns 0.
    r = futex6(&lock_word, FUTEX_UNLOCK_PI, 0, 0, 0, 0);
    if (r != 0) {
        fail("unlock_pi\n", 5);
    }
    if (lock_word != 0) {
        fail("unlock_pi did not clear the word\n", 6);
    }
    // LOCK_PI on a now-free word acquires it.
    r = futex6(&lock_word, FUTEX_LOCK_PI, 0, 0, 0, 0);
    if (r != 0 || lock_word != (u32)tid) {
        fail("lock_pi did not acquire a free word\n", 7);
    }
    // The PI requeue forms are ENOSYS, like the non-PI WAIT_REQUEUE.
    r = futex6(&lock_word, FUTEX_WAIT_REQUEUE_PI, 0, 0, 0, 0);
    if (!failed(r) || err(r) != ENOSYS) {
        fail("wait_requeue_pi not ENOSYS\n", 8);
    }

    puts_raw("futexpi\n");
    exit_group(0);
    return 0;
}
