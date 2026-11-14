// A guest that waits for signals from outside the process.
//
// Two rounds, because the two delivery paths differ. A signal that arrives while
// the guest is running its own code is delivered straight away: cold rewrites
// the interrupted context so the guest resumes at its handler. One that arrives
// while cold is emulating a syscall interrupts cold's own code, where there is
// no guest stack to build a handler frame on, so it is held until the trap
// returns. The second round blocks in `read` so the signal is certain to take
// that path.
//
// The pid printed is cold's, not a guest-only one: `getpid` reports the host's,
// which is what lets the driver signal the process the guest runs in.
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define SIGUSR1 10
#define SIGUSR2 12

struct guest_sigaction {
    void (*handler)(int);
    unsigned long mask[16];
    int flags;
    int pad;
    void (*restorer)(void);
};

extern int sigaction(int sig, const struct guest_sigaction *act,
                     struct guest_sigaction *oldact);
extern int getpid(void);
extern int *__errno_location(void);
#define errno (*__errno_location())

static volatile int hits;
static volatile int last_sig;

static void handler(int sig) {
    hits++;
    last_sig = sig;
}

static int install(int sig, void (*fn)(int)) {
    struct guest_sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.handler = fn;
    return sigaction(sig, &sa, 0);
}

int main(void) {
    install(SIGUSR1, handler);
    install(SIGUSR2, handler);
    printf("pid=%d\n", getpid());
    fflush(stdout);

    // Round one: a tight loop, so the signal interrupts guest code.
    while (hits < 1) { }
    printf("first hits=%d sig=%d\n", hits, last_sig);
    fflush(stdout);

    // Round two: blocked in a syscall, so the signal interrupts cold's own
    // emulation of it and is held until the trap returns. The host `read` comes
    // back with EINTR, so the guest's `read` fails with `errno == EINTR`:
    // printing that is what proves the signal really did arrive mid-syscall
    // rather than before it.
    char c;
    errno = 0;
    long n = read(0, &c, 1);
    printf("second hits=%d sig=%d read=%ld errno=%d\n", hits, last_sig, n, errno);
    return 0;
}
