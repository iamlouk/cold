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
#include <time.h>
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

// The first round spins in guest code, because that is the only place a signal
// can be delivered to. Bounded by the clock so a driver that never sends it
// fails this test instead of hanging the suite.
#define SPIN_MS 5000
#define CLOCK_STRIDE (1UL << 16)

static volatile int hits;
static volatile int last_sig;

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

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

    // Round one: a tight loop, so the signal interrupts guest code. The clock is
    // read once every `CLOCK_STRIDE` iterations — one `clock_gettime` per
    // iteration would turn the spin into a syscall loop, and a syscall loop is
    // not guest code the signal can interrupt.
    long start = now_ms();
    for (unsigned long i = 0; hits < 1; i++) {
        if ((i & (CLOCK_STRIDE - 1)) == 0 && now_ms() - start >= SPIN_MS) {
            printf("no signal after %d ms\n", SPIN_MS);
            return 1;
        }
    }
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
