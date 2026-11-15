// `CLONE_DETACHED`, which Linux accepts and ignores.
//
// The flag dates from before `CLONE_THREAD` existed: it asked the kernel not to
// keep a waitable record of the child. Since 2.6.16 it has been a no-op, and the
// kernel's `clone` accepts it without looking at it. musl passes it on every
// `pthread_create`, so a loader that refuses unknown flags answers `EINVAL` and
// musl reports `EAGAIN` — a thread that could have been created, reported as a
// resource shortage.
//
// This fixture is the direct check: the same thread cold already supports, with
// one extra bit set. It is not redundant with the musl pthread test, which would
// also fail if `clone` broke for some other reason; this one names the flag.
#include "guest.h"

#define CLONE_DETACHED 0x00400000

static volatile u32 ran;
static volatile u32 done;

static void child(void *arg) {
    (void)arg;
    publish(&ran, 1);
    if (wait_nonzero(&done) != 0) {
        fail("child never got done\n", 1);
    }
    thread_exit(0);
}

int guest_main(u64 *stack) {
    (void)stack;

    void *child_stack = mmap_anon(GUEST_STACK_SIZE);
    if (failed((i64)child_stack)) {
        fail("mmap\n", 2);
    }

    // The thread set cold supports, plus the flag Linux ignores.
    i64 tid = clone_thread_flags((char *)child_stack + GUEST_STACK_SIZE, NULL, NULL, child,
                                 NULL, CLONE_THREAD_FLAGS | CLONE_DETACHED);
    if (failed(tid)) {
        fail("clone detached\n", 3);
    }
    if (tid == 0) {
        fail("clone returned 0\n", 4);
    }

    if (wait_nonzero(&ran) != 0) {
        fail("child never ran\n", 5);
    }
    publish(&done, 1);

    // `clone3` carries the flags in a struct rather than a register, so the same
    // bit has to be accepted there too. A second child, because the two paths
    // are separate code.
    void *child_stack2 = mmap_anon(GUEST_STACK_SIZE);
    if (failed((i64)child_stack2)) {
        fail("mmap 2\n", 6);
    }
    ran = 0;
    i64 tid2 = clone3_thread_flags(child_stack2, GUEST_STACK_SIZE, NULL, NULL, child, NULL,
                                   CLONE_THREAD_FLAGS | CLONE_DETACHED);
    if (failed(tid2) || tid2 == 0) {
        fail("clone3 detached\n", 7);
    }
    if (wait_nonzero(&ran) != 0) {
        fail("child 2 never ran\n", 8);
    }
    publish(&done, 1);

    puts_raw("clonedetached\n");
    exit_group(0);
    return 0;
}
