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

#define SIGUSR1 10
#define SIGUSR2 12
#define SIGALRM 14
#define SIGTRAP 5
#define SIGSEGV 11
#define SIGKILL 9
#define SIG_BLOCK 0
#define SIG_UNBLOCK 1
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

static int hits;
static int last_sig;

static void handler(int sig) {
    hits++;
    last_sig = sig;
}

static int install(int sig, void (*fn)(int), int flags) {
    struct guest_sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.handler = fn;
    sa.flags = flags;
    return sigaction(sig, &sa, 0);
}

int main(void) {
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

    // SA_RESETHAND puts the action back to SIG_DFL after one delivery.
    install(SIGALRM, handler, SA_RESETHAND);
    raise(SIGALRM);
    printf("alrm hits=%d sig=%d\n", hits, last_sig);

    // A blocked signal is held, not delivered, and arrives on unblock.
    unsigned long block = 1UL << SIGUSR1;
    sigprocmask(SIG_BLOCK, &block, 0);
    raise(SIGUSR1);
    printf("blocked hits=%d\n", hits);
    sigprocmask(SIG_UNBLOCK, &block, 0);
    printf("unblocked hits=%d\n", hits);

    // The signals the loader keeps for itself are refused rather than accepted
    // and silently never delivered.
    printf("trap=%d\n", install(SIGTRAP, handler, 0));
    printf("segv=%d\n", install(SIGSEGV, handler, 0));
    printf("kill=%d\n", install(SIGKILL, handler, 0));

    return 0;
}
