// `clock_gettime` and the clock ids.
//
// The ids are the guest's, not the host's, and the two disagree for every clock
// a guest asks for: `CLOCK_MONOTONIC` is 1 on Linux and 6 on Darwin,
// `CLOCK_PROCESS_CPUTIME_ID` 2 and 12. A loader that passes the number through
// answers the wrong clock, and the wrong clock is not a small error — a monotonic
// deadline becomes a realtime one, which is decades away, so a timed wait never
// expires.
//
// The first check is the one that catches that: monotonic time is uptime, a few
// thousand seconds, and realtime is the epoch, more than a billion. Anything that
// confuses the two is off by thirty years.
#include "guest.h"

static struct timespec now(i64 clock) {
    struct timespec ts;
    if (sys2(SYS_CLOCK_GETTIME, clock, &ts) != 0) {
        fail("clock_gettime failed\n", 1);
    }
    return ts;
}

static i64 millis(struct timespec ts) {
    return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

int guest_main(u64 *sp) {
    (void)sp;

    // 1. Uptime versus the epoch. A pass-through of the guest's id answers
    //    realtime for both, and this is what notices.
    struct timespec mono = now(CLOCK_MONOTONIC);
    struct timespec real = now(CLOCK_REALTIME);
    if (mono.tv_sec > 1000000000) {
        fail("CLOCK_MONOTONIC is not monotonic\n", 2);
    }
    if (real.tv_sec < 1000000000) {
        fail("CLOCK_REALTIME is not the epoch\n", 3);
    }

    // 2. It advances, and by about as much as the sleep asked for. A clock that
    //    is stuck would pass every check above.
    struct timespec before = now(CLOCK_MONOTONIC);
    sleep_ms(20);
    struct timespec after = now(CLOCK_MONOTONIC);
    if (millis(after) - millis(before) < 15) {
        fail("CLOCK_MONOTONIC did not advance\n", 4);
    }

    // 3. The other clocks a libc asks for. Each is a different number on the
    //    host, so a pass-through fails here rather than silently.
    if (now(CLOCK_MONOTONIC_RAW).tv_sec > 1000000000) {
        fail("CLOCK_MONOTONIC_RAW is not monotonic\n", 5);
    }
    // `CLOCK_BOOTTIME` counts time spent asleep and `CLOCK_MONOTONIC` does not,
    // so boottime is never behind monotonic. Darwin's two clocks are the other
    // way round — `CLOCK_UPTIME_RAW` is the one that stops while the machine
    // sleeps — so mapping boottime onto it inverts the invariant. Only a host
    // that has slept since boot can tell the two mappings apart, which is why
    // this is an invariant rather than an equality.
    struct timespec boot = now(CLOCK_BOOTTIME);
    if (boot.tv_sec > 1000000000) {
        fail("CLOCK_BOOTTIME is not monotonic\n", 6);
    }
    if (boot.tv_sec < mono.tv_sec) {
        fail("CLOCK_BOOTTIME is behind CLOCK_MONOTONIC\n", 13);
    }
    // The coarse clocks have no Darwin equivalent, so they answer the precise
    // clock of the same name: still the right clock, only more precise than
    // asked for. Nothing else in the suite asks for either of them.
    if (now(CLOCK_REALTIME_COARSE).tv_sec < 1000000000) {
        fail("CLOCK_REALTIME_COARSE is not the epoch\n", 14);
    }
    if (now(CLOCK_MONOTONIC_COARSE).tv_sec > 1000000000) {
        fail("CLOCK_MONOTONIC_COARSE is not monotonic\n", 15);
    }
    // CPU time is small and non-negative; the point is that it is answered at
    // all, since Darwin numbers these 12 and 16 where Linux says 2 and 3.
    if (now(CLOCK_PROCESS_CPUTIME_ID).tv_sec > 1000000) {
        fail("CLOCK_PROCESS_CPUTIME_ID is not CPU time\n", 7);
    }
    if (now(CLOCK_THREAD_CPUTIME_ID).tv_sec > 1000000) {
        fail("CLOCK_THREAD_CPUTIME_ID is not CPU time\n", 8);
    }

    // 4. A clock neither system has is EINVAL, not a silent realtime answer.
    struct timespec junk;
    i64 r = sys2(SYS_CLOCK_GETTIME, 0x7fff, &junk);
    if (!failed(r) || err(r) != EINVAL) {
        fail("unknown clock should be EINVAL\n", 9);
    }
    // And a pointer the guest never mapped is EFAULT.
    r = sys2(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, (void *)1);
    if (!failed(r) || err(r) != EFAULT) {
        fail("bad pointer should be EFAULT\n", 10);
    }

    // 5. The reason any of this matters. `FUTEX_WAIT_BITSET` takes an *absolute*
    //    deadline, and a monotonic one is only a deadline if `clock_gettime`
    //    answers the monotonic clock. With the id ignored the deadline is in the
    //    past, so the wait returns ETIMEDOUT at once instead of after 20 ms.
    static u32 word;
    struct timespec deadline = now(CLOCK_MONOTONIC);
    deadline.tv_nsec += 20 * 1000 * 1000;
    if (deadline.tv_nsec >= 1000000000) {
        deadline.tv_sec += 1;
        deadline.tv_nsec -= 1000000000;
    }
    struct timespec start = now(CLOCK_MONOTONIC);
    r = futex_wait_bitset(&word, 0, &deadline, FUTEX_BITSET_MATCH_ANY);
    struct timespec end = now(CLOCK_MONOTONIC);
    if (!failed(r) || err(r) != ETIMEDOUT) {
        fail("absolute deadline should time out\n", 11);
    }
    if (millis(end) - millis(start) < 15) {
        fail("absolute deadline fired immediately\n", 12);
    }

    puts_raw("clocks\n");
    exit_group(0);
    return 0;
}
