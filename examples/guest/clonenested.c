// A guest whose *worker* creates another thread.
//
// This is the case the jump-out-and-back round trip has to get right per thread:
// `clone` leaves the trap handler through a thread-local `sigsetjmp` buffer, and a
// nested clone from a worker must not clobber the main thread's. The output order
// is deterministic — B writes before it exits, A waits for B, main waits for A —
// so a clobbered buffer shows up as a missing line or a wrong order rather than as
// a hang.
#include "guest.h"

#define STACK_SIZE 65536

static volatile u32 a_parent;
static volatile u32 a_child;
static volatile u32 b_parent;
static volatile u32 b_child;
static void *stack_a;
static void *stack_b;
// Each waiter publishes its own `go` once it has read the child's SETTID word, so
// the child cannot exit and clear it first.
static volatile u32 go_a;
static volatile u32 go_b;
// Published by each child once it is running guest code, which is the first
// moment `CLONE_CHILD_SETTID` is guaranteed to have been written.
static volatile u32 b_started;
static volatile u32 a_started;

static void thread_b(void *arg) {
    (void)arg;
    puts_raw("b\n");
    publish(&b_started, 1);
    if (wait_nonzero(&go_b) != 0) {
        fail("b never got go\n", 10);
    }
    thread_exit(0);
}

static void thread_a(void *arg) {
    (void)arg;
    i64 tid = clone_thread((char *)stack_b + STACK_SIZE, (u32 *)&b_parent,
                           (u32 *)&b_child, thread_b, NULL);
    if (failed(tid)) {
        fail("clone b\n", 3);
    }
    if (wait_nonzero(&b_started) != 0) {
        fail("b never ran\n", 4);
    }
    if (b_child != (u32)tid) {
        fail("b tid\n", 8);
    }
    publish(&go_b, 1);
    if (wait_zero(&b_child) != 0) {
        fail("b stuck\n", 6);
    }
    puts_raw("a\n");
    publish(&a_started, 1);
    if (wait_nonzero(&go_a) != 0) {
        fail("a never got go\n", 11);
    }
    thread_exit(0);
}

int guest_main(u64 *stack) {
    (void)stack;

    stack_a = mmap_anon(STACK_SIZE);
    stack_b = mmap_anon(STACK_SIZE);
    if (failed((i64)stack_a) || failed((i64)stack_b)) {
        fail("mmap\n", 1);
    }

    i64 tid = clone_thread((char *)stack_a + STACK_SIZE, (u32 *)&a_parent,
                           (u32 *)&a_child, thread_a, NULL);
    if (failed(tid)) {
        fail("clone a\n", 2);
    }
    if (wait_nonzero(&a_started) != 0) {
        fail("a never ran\n", 5);
    }
    if (a_child != (u32)tid) {
        fail("a tid\n", 9);
    }
    publish(&go_a, 1);
    if (wait_zero(&a_child) != 0) {
        fail("a stuck\n", 7);
    }
    puts_raw("m\n");
    exit_group(0);
    return 0;
}
