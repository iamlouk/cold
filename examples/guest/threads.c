// A guest with two threads, written against raw syscalls so it needs no libc and
// therefore no TLS: the loader's thread pointer is still one value for the whole
// process, which is the TLS phase's problem.
//
// It pins the whole `clone` path: the child starts at the instruction after the
// parent's `brk` with x0 == 0, both threads can make syscalls, the child's `exit`
// ends only that thread, `CLONE_PARENT_SETTID` and `CLONE_CHILD_SETTID` write two
// *different* words (so neither can be dropped unnoticed), `CLONE_CHILD_CLEARTID`
// clears the word the parent waits on (which is what `pthread_join` waits for),
// and `gettid` differs between the two.
#include "guest.h"

#define CHILD_STACK_SIZE 65536

static volatile u32 parent_tid;
static volatile u32 child_tid;
static volatile u32 child_seen;
// Published by the child once it is running guest code, which is the first
// moment `CLONE_CHILD_SETTID` is guaranteed to have been written.
static volatile u32 started;
// The child waits for this before exiting, so the parent can read the
// `CLONE_CHILD_SETTID` word while the child is still alive. Without it the child
// can exit — and clear the word — before the parent ever looks.
static volatile u32 go;

static void child(void *arg) {
    (void)arg;
    // Touch the stack first: the child's sp has to be inside its own mapping,
    // which is what catches a wrong `sp`.
    volatile u64 probe = 1;
    (void)probe;

    child_seen = sys_gettid();
    puts_raw("child\n");
    // Publish the store above before the tid word is cleared, or the parent can
    // see the clear first and read a stale 0.
    __asm__ volatile("dmb ish" ::: "memory");
    publish(&started, 1);
    if (wait_nonzero(&go) != 0) {
        fail("child never got go\n", 8);
    }
    // exit, not exit_group: this thread ends and the process must survive.
    thread_exit(0);
}

int guest_main(u64 *stack) {
    (void)stack;

    void *base = mmap_anon(CHILD_STACK_SIZE);
    if (failed((i64)base)) {
        fail("mmap\n", 1);
    }

    i64 tid = clone_thread((char *)base + CHILD_STACK_SIZE, (u32 *)&parent_tid,
                           (u32 *)&child_tid, child, NULL);
    if (failed(tid)) {
        fail("clone\n", 2);
    }

    // `CLONE_PARENT_SETTID` is written before the child can run, so it is already
    // there. `CLONE_CHILD_SETTID` is the child's own write, to a different word,
    // and must agree.
    if (parent_tid != (u32)tid) {
        fail("parent tid\n", 3);
    }

    // `CLONE_CHILD_SETTID` is the child's own write, so the parent has to wait
    // for the child to be running before it can read it.
    if (wait_nonzero(&started) != 0) {
        fail("child never ran\n", 4);
    }
    if (child_tid != (u32)tid) {
        fail("child tid\n", 5);
    }
    publish(&go, 1);
    if (wait_zero(&child_tid) != 0) {
        fail("child never exited\n", 6);
    }
    __asm__ volatile("dmb ishld" ::: "memory");

    // The child's `child_seen` store must be visible now that it has exited.
    if (child_seen == 0) {
        fail("child store lost\n", 9);
    }
    // The two threads must not share a tid.
    if (sys_gettid() == child_seen) {
        fail("same tid\n", 7);
    }

    puts_raw("main\n");
    exit_group(0);
    return 0;
}
