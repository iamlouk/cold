// A guest that asks `clone`/`clone3` for things cold cannot provide, and checks
// that each one is refused with the errno Linux would use.
//
// This is the other half of `threads.c`: that one proves a thread works, this one
// proves a *process* does not. Without it, a `clone` that quietly created a thread
// for `CLONE_NEWPID` would look like success.
#include "guest.h"

#define CLONE_VFORK 0x00004000
#define CLONE_NEWPID 0x20000000
#define SIGCHLD 17

struct clone_case {
    u64 flags;
    u64 sp;
    i64 want;
};

static const struct clone_case cases[] = {
    // No CLONE_THREAD: a separate process.
    {CLONE_VM, 0x1000, -ENOSYS},
    // No CLONE_VM: a separate address space.
    {CLONE_THREAD, 0x1000, -ENOSYS},
    // CLONE_VFORK suspends the parent until the child execs, and cold has no exec.
    {CLONE_VM | CLONE_THREAD | CLONE_SIGHAND | CLONE_VFORK, 0x1000, -ENOSYS},
    // A namespace is not a thread, and must not be silently ignored.
    {CLONE_VM | CLONE_THREAD | CLONE_SIGHAND | CLONE_NEWPID, 0x1000, -ENOSYS},
    // A thread with no stack of its own would run on the parent's.
    {CLONE_VM | CLONE_THREAD | CLONE_SIGHAND, 0, -EINVAL},
};

static struct clone_args args;

int guest_main(u64 *stack) {
    (void)stack;

    for (u64 i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        i64 r = sys6(SYS_CLONE, (i64)cases[i].flags, (i64)cases[i].sp, 0, 0, 0, 0);
        if (r != cases[i].want) {
            fail("clone\n", 1);
        }
    }

    // clone3: a size that does not cover the struct, and one past it.
    args.flags = CLONE_THREAD_FLAGS;
    if (sys2(SYS_CLONE3, &args, 0) != -EINVAL) {
        fail("clone3 size 0\n", 2);
    }
    if (sys2(SYS_CLONE3, &args, 96) != -EINVAL) {
        fail("clone3 size 96\n", 3);
    }
    // A non-zero exit signal means a process, not a thread.
    args.exit_signal = SIGCHLD;
    if (sys2(SYS_CLONE3, &args, sizeof(args)) != -ENOSYS) {
        fail("clone3 exit_signal\n", 4);
    }

    puts_raw("refused\n");
    exit_group(0);
    return 0;
}
