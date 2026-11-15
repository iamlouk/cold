// fork: a second process, and the child resumes guest code.
//
// aarch64 has no `fork` syscall — glibc's `_Fork` is `clone(SIGCHLD, 0)` — so
// this is a `clone` without `CLONE_VM`. The child gets its own address space and
// resumes in the caller's frame, which is what `fork` means. `vfork` and
// `clone3` with an exit signal reach the same path.
#include "guest.h"

#define CLONE_VFORK 0x00004000
#define SIGCHLD 17

// Run `spawn`, then check the child ran and exited with `want`.
static void round_trip(const char *what, i64 pid, i64 parent, int want) {
    if (failed(pid)) {
        fail(what, 1);
    }
    if (pid == 0) {
        // The child is a copy of the parent, so it can still syscall.
        if (sys_getpid() == parent) {
            fail("child has the parent's pid\n", 2);
        }
        exit_group(want);
    }
    if (pid == parent) {
        fail("spawn returned the parent's own pid\n", 3);
    }
    int status = 0;
    if (sys_wait4(pid, &status, 0, 0) != pid) {
        fail("wait4 did not return the child\n", 4);
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != want) {
        fail("child status wrong\n", 5);
    }
}

int guest_main(u64 *stack) {
    (void)stack;
    i64 parent = sys_getpid();

    round_trip("fork failed\n", sys_fork(), parent, 7);
    puts_raw("fork\n");

    // vfork shares the address space on Linux; cold answers it with a private
    // copy, which is a superset of what POSIX lets the child rely on.
    round_trip("vfork failed\n", sys6(SYS_CLONE, CLONE_VM | CLONE_VFORK | SIGCHLD, 0, 0, 0, 0, 0), parent, 8);
    puts_raw("vfork\n");

    // clone3 with a non-zero exit signal is a process, not a thread — even
    // though the flags alone would describe one.
    static struct clone_args args;
    args.flags = CLONE_THREAD_FLAGS;
    args.exit_signal = SIGCHLD;
    round_trip("clone3 failed\n", sys2(SYS_CLONE3, &args, sizeof(args)), parent, 9);
    puts_raw("clone3\n");

    exit_group(0);
    return 0;
}
