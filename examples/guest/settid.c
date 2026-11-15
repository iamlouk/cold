// `set_tid_address`, and what it does to `CLONE_CHILD_CLEARTID`.
//
// Linux has one word per thread that the kernel zeroes on exit, and
// `set_tid_address` is how a thread points it somewhere else. `clone` with
// `CLONE_CHILD_CLEARTID` sets the same word, so a thread that calls
// `set_tid_address` afterwards *replaces* the address `clone` installed — the
// original word is then never cleared. That override is the interesting part here,
// and it is what a `pthread_join` implementation depends on.
//
// The words start out holding sentinels rather than zero, so "still there" and
// "cleared" are distinguishable without racing the worker's exit. `clone` is asked
// for `CLONE_CHILD_CLEARTID` but *not* `CLONE_CHILD_SETTID`, so the word it names
// is only ever touched by the clear.
#include "guest.h"

static volatile u32 main_word = 0x123;
static volatile u32 clone_word = 0xbee;
static volatile u32 worker_word = 0xdea;
static volatile u32 started;

static void worker(void *arg) {
    (void)arg;
    i64 tid = sys1(SYS_SET_TID_ADDRESS, (u64)&worker_word);
    if (tid != sys_gettid()) {
        fail("worker tid\n", 9);
    }
    publish(&started, 1);
    thread_exit(0);
}

int guest_main(u64 *stack) {
    (void)stack;

    // 1. The main thread's tid is the process id, and its word is left alone
    //    because the main thread has not exited.
    if (sys1(SYS_SET_TID_ADDRESS, (u64)&main_word) != sys_getpid()) {
        fail("main tid\n", 1);
    }
    if (main_word != 0x123) {
        fail("main word\n", 2);
    }

    void *base = mmap_anon(GUEST_STACK_SIZE);
    if (failed((i64)base)) {
        fail("mmap\n", 3);
    }
    // `CLONE_CHILD_CLEARTID` without `CLONE_CHILD_SETTID`, so the word `clone`
    // names is only ever touched by the clear.
    i64 tid = clone_thread_flags((char *)base + GUEST_STACK_SIZE, NULL,
                                 (u32 *)&clone_word, worker, NULL,
                                 CLONE_THREAD_FLAGS & ~CLONE_CHILD_SETTID);
    if (failed(tid)) {
        fail("clone\n", 4);
    }

    if (wait_nonzero(&started) != 0) {
        fail("worker never ran\n", 5);
    }
    if (wait_zero(&worker_word) != 0) {
        fail("worker never exited\n", 6);
    }
    // 2. `set_tid_address` moved the clear-on-exit word, so the address `clone`
    //    installed still holds its sentinel.
    if (clone_word != 0xbee) {
        fail("clone word cleared\n", 7);
    }
    // The worker's `set_tid_address` must not have cleared the main thread's word.
    if (main_word != 0x123) {
        fail("main word cleared by the worker\n", 8);
    }

    puts_raw("settid\n");
    exit_group(0);
    return 0;
}
