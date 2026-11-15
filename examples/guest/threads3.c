// The same two-thread guest as `threads.c`, but created with `clone3`.
//
// glibc prefers `clone3` over `clone` when the kernel has it, so refusing it
// would mean relying on the guest's `ENOSYS` fallback. The difference that
// matters: `clone3` names the *base* of the child's stack and its size, where
// `clone` names the top. The child checks the `sp` the shim handed it against the
// mapping rather than relying on a fault, because a store just below the mapping
// may well land in something else that is mapped.
#include "guest.h"

#define CHILD_STACK_SIZE 65536

static volatile u32 parent_tid;
static volatile u32 child_tid;
static volatile u32 child_seen;
// Published by the child once it is running guest code, which is the first
// moment `CLONE_CHILD_SETTID` is guaranteed to have been written.
static volatile u32 started;
static void *stack_base;
// The child waits for this before exiting, so the parent can read the
// `CLONE_CHILD_SETTID` word while the child is still alive.
static volatile u32 go;

static void child(void *arg) {
    (void)arg;
    // `clone3` names the base and the size, so sp must be base + size. Checked
    // rather than assumed: a store just below the mapping would not fault.
    if (guest_child_sp != (u64)stack_base + CHILD_STACK_SIZE) {
        fail("wrong sp\n", 2);
    }
    volatile u64 probe = 1;
    (void)probe;

    child_seen = (u32)sys_gettid();
    puts_raw("child\n");
    __asm__ volatile("dmb ish" ::: "memory");
    publish(&started, 1);
    if (wait_nonzero(&go) != 0) {
        fail("child never got go\n", 9);
    }
    thread_exit(0);
}

int guest_main(u64 *stack) {
    (void)stack;

    stack_base = mmap_anon(CHILD_STACK_SIZE);
    if (failed((i64)stack_base)) {
        fail("mmap\n", 1);
    }

    i64 tid = clone3_thread(stack_base, CHILD_STACK_SIZE, (u32 *)&parent_tid,
                            (u32 *)&child_tid, child, NULL);
    if (failed(tid)) {
        fail("clone3\n", 3);
    }
    if (parent_tid != (u32)tid) {
        fail("parent tid\n", 4);
    }
    if (wait_nonzero(&started) != 0) {
        fail("child never ran\n", 5);
    }
    if (child_tid != (u32)tid) {
        fail("child tid\n", 6);
    }
    publish(&go, 1);
    if (wait_zero(&child_tid) != 0) {
        fail("child never exited\n", 7);
    }
    __asm__ volatile("dmb ishld" ::: "memory");
    if (child_seen == 0) {
        fail("child store lost\n", 10);
    }
    if ((u32)sys_gettid() == child_seen) {
        fail("same tid\n", 8);
    }

    puts_raw("main\n");
    exit_group(0);
    return 0;
}
