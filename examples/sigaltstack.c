// A guest that sets an alternate signal stack.
//
// cold records the stack rather than using it: its own handlers already own the
// process's alternate stack, and a guest handler that ran on it would share
// 64 KiB with the SIGTRAP handler that has to run underneath it. So what this
// checks is that the syscall round-trips — a guest that reads back what it set
// gets what it set, and a disabled stack reads back as disabled.
//
// The sysroot has no <asm/sigcontext.h>, so <signal.h> will not compile. The
// pieces used here are declared instead, with the layout measured from the
// sysroot's own headers: `stack_t` is 24 bytes, with `ss_flags` between the
// pointer and the size.
#include <stdio.h>
#include <string.h>

#define SS_DISABLE 2

struct guest_stack_t {
    void *ss_sp;
    int ss_flags;
    int pad;
    unsigned long ss_size;
};

extern int sigaltstack(const struct guest_stack_t *ss, struct guest_stack_t *oldss);

static char altstack[8192];

int main(void) {
    // Nothing set yet, so the kernel reports a disabled stack.
    struct guest_stack_t old;
    memset(&old, 0, sizeof old);
    printf("initial=%d flags=%d\n", sigaltstack(0, &old), old.ss_flags);

    // Setting one reads back with the same pointer and size, and no flags.
    struct guest_stack_t ss;
    memset(&ss, 0, sizeof ss);
    ss.ss_sp = altstack;
    ss.ss_size = sizeof altstack;
    printf("set=%d\n", sigaltstack(&ss, 0));

    memset(&old, 0, sizeof old);
    sigaltstack(0, &old);
    printf("readback sp=%d size=%d flags=%d\n", old.ss_sp == altstack,
           old.ss_size == sizeof altstack, old.ss_flags);

    // `SS_DISABLE` takes it back out, and the size is ignored.
    memset(&ss, 0, sizeof ss);
    ss.ss_flags = SS_DISABLE;
    printf("disable=%d\n", sigaltstack(&ss, 0));

    memset(&old, 0, sizeof old);
    sigaltstack(0, &old);
    printf("disabled flags=%d\n", old.ss_flags);

    return 0;
}
