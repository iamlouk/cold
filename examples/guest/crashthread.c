// A crash on a worker thread kills the process, the way it does on Linux.
//
// A guest thread is a host thread, and cold's crash handler jumps back to the
// frame that called the guest. On a worker there is no such frame that leads to
// the report, so the jump would end only that thread and leave the process
// running with one fewer worker — a guest that would have died on Linux keeps
// going here.
//
// The main thread waits on the child's clear-on-exit word, which only the child
// *finishing* can zero. A fatal crash never gets there, so the process dies and
// the status is 139; a loader that survives the crash wakes the wait and says so
// by name. Waiting on the exit rather than on an "about to crash" flag is what
// makes this deterministic: there is no window in which the child has announced
// itself but not yet faulted.
#include "guest.h"

static u32 child_tid;
static u64 stack[GUEST_STACK_WORDS] __attribute__((aligned(16)));

static void child(void *arg) {
    (void)arg;
    // A null dereference: SIGSEGV, so the process's status is 139 if the crash
    // is fatal. Offset 8 rather than 0 because a fault at address 0 is the one
    // case a loader might special-case.
    *(volatile u64 *)8 = 0;
    thread_exit(0);
}

int guest_main(u64 *sp) {
    (void)sp;
    i64 tid = clone_thread(stack + GUEST_STACK_WORDS, NULL, &child_tid, child, NULL);
    if (failed(tid)) {
        fail("clone\n", 1);
    }
    // `CLONE_CHILD_SETTID` wrote the tid before `clone` returned, so this waits
    // for the child to finish rather than for it to start.
    if (wait_zero(&child_tid) != 0) {
        fail("child never finished\n", 2);
    }
    puts_raw("survived the crash\n");
    exit_group(0);
    return 0;
}
