// A guest that sets an alternate signal stack and runs a handler on it.
//
// `sigaltstack` round-trips: a guest that reads back what it set gets what it
// set, and a disabled stack reads back as disabled. And a handler installed
// with `SA_ONSTACK` really runs on the alternate stack: cold builds the signal
// frame at the top of the registered region (the guest's memory, not cold's
// own altstack, which cold's trap handler keeps) and the handler's sp lands
// inside it. While the handler runs, `sigaltstack` reports `SS_ONSTACK`.
//
// The sysroot has no <asm/sigcontext.h>, so <signal.h> will not compile. The
// pieces used here are declared instead, with the layouts measured from the
// sysroot's own headers: `stack_t` is 24 bytes, with `ss_flags` between the
// pointer and the size; `struct sigaction` is 152 bytes, with the 128-byte
// `sigset_t` between the handler and the flags.
#include <stdio.h>
#include <string.h>

#define SS_ONSTACK 1
#define SS_DISABLE 2
#define SIGUSR1 10
#define SIGUSR2 12
#define SA_ONSTACK 0x08000000

struct guest_stack_t {
    void *ss_sp;
    int ss_flags;
    int pad;
    unsigned long ss_size;
};

struct guest_sigaction {
    void (*handler)(int);
    unsigned long mask[16];
    int flags;
    int pad;
    void (*restorer)(void);
};

extern int sigaltstack(const struct guest_stack_t *ss, struct guest_stack_t *oldss);
extern int sigaction(int sig, const struct guest_sigaction *act,
                     struct guest_sigaction *oldact);
extern int raise(int sig);

static char altstack[8192];

static volatile unsigned long handler_sp;
static volatile int handler_flags;
static volatile int got;

static void onstack_handler(int sig) {
    unsigned long sp;
    asm volatile("mov %0, sp" : "=r"(sp));
    handler_sp = sp;
    struct guest_stack_t old;
    memset(&old, 0, sizeof old);
    sigaltstack(0, &old);
    handler_flags = old.ss_flags;
    got = sig;
}

static void plain_handler(int sig) {
    unsigned long sp;
    asm volatile("mov %0, sp" : "=r"(sp));
    handler_sp = sp;
    got = sig;
}

static int install(int sig, void (*fn)(int), int flags) {
    struct guest_sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.handler = fn;
    sa.flags = flags;
    return sigaction(sig, &sa, 0);
}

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

    // A handler installed with `SA_ONSTACK` runs on the altstack: its sp is
    // inside the registered region, and `sigaltstack` reports `SS_ONSTACK`
    // while it runs.
    printf("install=%d\n", install(SIGUSR1, onstack_handler, SA_ONSTACK));
    raise(SIGUSR1);
    printf("onstack=%d sig=%d\n",
           handler_sp >= (unsigned long)altstack
               && handler_sp < (unsigned long)altstack + sizeof altstack,
           got == SIGUSR1);
    printf("onstack_flag=%d\n", handler_flags & SS_ONSTACK);

    // Back on the main stack, the flag is gone again.
    memset(&old, 0, sizeof old);
    sigaltstack(0, &old);
    printf("after_flag=%d\n", old.ss_flags & SS_ONSTACK);

    // The control: a handler *without* `SA_ONSTACK` runs on the normal stack.
    printf("install2=%d\n", install(SIGUSR2, plain_handler, 0));
    raise(SIGUSR2);
    printf("plain_off_alt=%d sig=%d\n",
           !(handler_sp >= (unsigned long)altstack
               && handler_sp < (unsigned long)altstack + sizeof altstack),
           got == SIGUSR2);

    // A stack smaller than Linux's `MINSIGSTKSZ` (4096) is refused with ENOMEM.
    memset(&ss, 0, sizeof ss);
    ss.ss_sp = altstack;
    ss.ss_size = 1024;
    extern int *__errno_location(void);
    printf("small=%d errno=%d\n", sigaltstack(&ss, 0), *__errno_location());

    // `SS_DISABLE` takes the stack back out, and the size is ignored.
    memset(&ss, 0, sizeof ss);
    ss.ss_flags = SS_DISABLE;
    printf("disable=%d\n", sigaltstack(&ss, 0));

    memset(&old, 0, sizeof old);
    sigaltstack(0, &old);
    printf("disabled flags=%d\n", old.ss_flags);

    return 0;
}
