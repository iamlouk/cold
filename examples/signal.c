// A guest that installs its own signal handlers.
//
// The loader does not call the handler itself: it rewrites the interrupted
// context so the guest resumes *at* the handler, which keeps the handler on the
// guest's own stack running as ordinary guest code. That is what lets the
// handler return through `rt_sigreturn` as a plain syscall.
//
// The sysroot has no <asm/sigcontext.h>, so <signal.h> will not compile. The
// pieces used here are declared instead, with the layouts measured from the
// sysroot's own headers: `struct sigaction` is 152 bytes on aarch64, with the
// 128-byte `sigset_t` between the handler and the flags.
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define SIGUSR1 10
#define SIGUSR2 12
#define SIGALRM 14
#define SIGTRAP 5
#define SIGSEGV 11
#define SIGBUS 7
#define SIGKILL 9
#define SIGSTOP 19
#define SIG_BLOCK 0
#define SIG_UNBLOCK 1
#define SIG_SETMASK 2
#define SA_SIGINFO 4
#define SA_RESETHAND 0x80000000

struct guest_sigaction {
    void (*handler)(int);
    unsigned long mask[16];
    int flags;
    int pad;
    void (*restorer)(void);
};

extern int sigaction(int sig, const struct guest_sigaction *act,
                     struct guest_sigaction *oldact);
extern int sigprocmask(int how, const unsigned long *set, unsigned long *oldset);
extern int raise(int sig);
extern int kill(int pid, int sig);
extern int getpid(void);
extern int *__errno_location(void);
#define errno (*__errno_location())

static int hits;
static int last_sig;
static int info_sig;
static int nested;

static void handler(int sig) {
    hits++;
    last_sig = sig;
}

// `SA_SIGINFO` handlers take three arguments: the signal, a `siginfo_t` and a
// `ucontext_t`. Only `si_signo` is checked here, which is the first `int` of
// the `siginfo_t` cold builds.
static void info_handler(int sig, void *info, void *uc) {
    (void)uc;
    hits++;
    last_sig = sig;
    info_sig = *(int *)info;
}

// Raises SIGUSR1 from inside its own handler. The action's mask blocks
// SIGUSR1, so the raise must be held until this handler returns rather than
// nesting: `nested` records the count it saw, which is 1 if it was held.
static void masked_handler(int sig) {
    hits++;
    last_sig = sig;
    raise(SIGUSR1);
    nested = hits;
}

static int install(int sig, void (*fn)(int), int flags) {
    struct guest_sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.handler = fn;
    sa.flags = flags;
    return sigaction(sig, &sa, 0);
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    // A handler runs, and the guest carries on afterwards: the return path is
    // `rt_sigreturn`, which the restorer stub traps into.
    install(SIGUSR1, handler, 0);
    raise(SIGUSR1);
    printf("usr1 hits=%d sig=%d\n", hits, last_sig);

    // Twice, to prove the frame is rebuilt rather than consumed.
    raise(SIGUSR1);
    printf("again hits=%d\n", hits);

    // A second signal gets its own handler.
    install(SIGUSR2, handler, 0);
    raise(SIGUSR2);
    printf("usr2 hits=%d sig=%d\n", hits, last_sig);

    // `oldact` reports what was installed, so a guest can save and restore it.
    struct guest_sigaction old;
    memset(&old, 0, sizeof old);
    printf("oldact=%d same=%d\n", sigaction(SIGUSR2, 0, &old),
           old.handler == handler);

    // `kill(getpid(), sig)` is the same delivery as `raise`, through the other
    // syscall: `raise` is `tgkill`, `kill` names the process.
    printf("kill=%d\n", kill(getpid(), SIGUSR1));
    printf("killed hits=%d sig=%d\n", hits, last_sig);

    // Signal 0 is an existence check, not a delivery.
    printf("probe=%d hits=%d\n", kill(getpid(), 0), hits);

    // `SA_RESETHAND` puts the action back to SIG_DFL after one delivery.
    install(SIGALRM, handler, SA_RESETHAND);
    raise(SIGALRM);
    printf("alrm hits=%d sig=%d\n", hits, last_sig);
    memset(&old, 0, sizeof old);
    sigaction(SIGALRM, 0, &old);
    printf("resethand=%d\n", old.handler == 0);

    // The action's own mask blocks a signal for the handler's duration, so a
    // raise from inside the handler is held rather than nested.
    struct guest_sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.handler = masked_handler;
    sa.mask[SIGUSR1 / (8 * sizeof sa.mask[0])] |= 1UL << (SIGUSR1 % (8 * sizeof sa.mask[0]));
    sigaction(SIGUSR2, &sa, 0);
    raise(SIGUSR2);
    printf("masked nested=%d hits=%d sig=%d\n", nested, hits, last_sig);

    // `SA_SIGINFO` puts the `siginfo_t` in the handler's second argument.
    install(SIGUSR2, (void (*)(int))info_handler, SA_SIGINFO);
    raise(SIGUSR2);
    printf("siginfo hits=%d sig=%d info=%d\n", hits, last_sig, info_sig);

    // `SIG_IGN` discards the signal: no handler runs and the guest survives.
    install(SIGUSR2, (void (*)(int))1, 0);
    raise(SIGUSR2);
    printf("ignored hits=%d\n", hits);

    // `SIG_DFL` puts the host's default action back, which `oldact` reports as
    // the null handler.
    install(SIGUSR2, 0, 0);
    memset(&old, 0, sizeof old);
    sigaction(SIGUSR2, 0, &old);
    printf("dfl=%d\n", old.handler == 0);

    // A blocked signal is held, not delivered, and arrives on unblock.
    unsigned long block = 1UL << SIGUSR1;
    sigprocmask(SIG_BLOCK, &block, 0);
    raise(SIGUSR1);
    printf("blocked hits=%d\n", hits);
    sigprocmask(SIG_UNBLOCK, &block, 0);
    printf("unblocked hits=%d\n", hits);

    // `oldset` reports the mask from before the change, and `SIG_SETMASK`
    // replaces it outright.
    unsigned long oldset = 0;
    sigprocmask(SIG_SETMASK, &block, &oldset);
    printf("oldset=%d\n", oldset == 0);
    sigprocmask(SIG_SETMASK, &oldset, 0);
    printf("cleared hits=%d\n", hits);

    // The signals the loader keeps for itself are refused rather than accepted
    // and silently never delivered, and the refusal is `EINVAL`.
    errno = 0;
    printf("trap=%d errno=%d\n", install(SIGTRAP, handler, 0), errno);
    errno = 0;
    printf("segv=%d errno=%d\n", install(SIGSEGV, handler, 0), errno);
    errno = 0;
    printf("bus=%d errno=%d\n", install(SIGBUS, handler, 0), errno);
    errno = 0;
    printf("kill=%d errno=%d\n", install(SIGKILL, handler, 0), errno);
    errno = 0;
    printf("stop=%d errno=%d\n", install(SIGSTOP, handler, 0), errno);

    return 0;
}
