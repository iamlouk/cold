// The time and process-info syscalls: `nanosleep`, `clock_nanosleep`,
// `clock_getres`, `gettimeofday`, `times`, `getrusage`, `sched_yield`,
// `sched_getaffinity`, `sysinfo`, `prctl`, `getppid`, `getpgid`, `getsid`,
// `membarrier`.
//
//   make -C tests build/timesys.elf
#include "guest.h"

#define CLOCK_REALTIME 0
#define CLOCK_MONOTONIC 1
#define TIMER_ABSTIME 1
#define RUSAGE_SELF 0
#define PR_SET_PDEATHSIG 1
#define PR_GET_DUMPABLE 3
#define PR_SET_NAME 15
#define PR_GET_NAME 16
#define PR_SET_NO_NEW_PRIVS 38
#define MEMBARRIER_CMD_QUERY 0

struct timeval {
    i64 tv_sec;
    i64 tv_usec;
};

// Linux's `struct rusage`: two `timeval`s then fourteen `long`s.
struct rusage_min {
    struct timeval ru_utime;
    struct timeval ru_stime;
    i64 ru_maxrss;
    i64 rest[13];
};

// Linux's `struct sysinfo`, 112 bytes.
struct sysinfo_min {
    i64 uptime;
    u64 loads[3];
    u64 totalram;
    u64 freeram;
    u64 sharedram;
    u64 bufferram;
    u64 totalswap;
    u64 freeswap;
    u16 procs;
    u16 pad;
    u64 totalhigh;
    u64 freehigh;
    u32 mem_unit;
    u8 tail[4];
};

static int same(const char *a, const char *b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

int guest_main(u64 *stack) {
    (void)stack;

    // `clock_getres` reports the host's resolution, which is never zero.
    struct timespec res = {0, 0};
    if (sys2(SYS_CLOCK_GETRES, CLOCK_MONOTONIC, &res) != 0 || res.tv_nsec <= 0) {
        fail("clock_getres\n", 1);
    }

    // `gettimeofday` is the host's wall clock, so it is past 2020 and moves.
    struct timeval tv = {0, 0};
    if (sys2(SYS_GETTIMEOFDAY, &tv, 0) != 0 || tv.tv_sec < 1600000000) {
        fail("gettimeofday\n", 2);
    }
    struct timeval tv2 = {0, 0};
    if (sys2(SYS_GETTIMEOFDAY, &tv2, 0) != 0 || tv2.tv_sec < tv.tv_sec) {
        fail("gettimeofday backwards\n", 3);
    }

    // `nanosleep` for a millisecond, and the same through `clock_nanosleep`.
    struct timespec ms = {0, 1000000};
    if (sys2(SYS_NANOSLEEP, &ms, 0) != 0) {
        fail("nanosleep\n", 4);
    }
    if (sys4(SYS_CLOCK_NANOSLEEP, CLOCK_MONOTONIC, 0, &ms, 0) != 0) {
        fail("clock_nanosleep\n", 5);
    }

    // An absolute deadline one millisecond out. `clock_nanosleep` returns the
    // error number itself, not -1 with `errno` set.
    struct timespec now = {0, 0};
    if (sys2(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, &now) != 0) {
        fail("clock_gettime\n", 6);
    }
    struct timespec abs = {now.tv_sec, now.tv_nsec + 1000000};
    if (abs.tv_nsec >= 1000000000) {
        abs.tv_nsec -= 1000000000;
        abs.tv_sec++;
    }
    if (sys4(SYS_CLOCK_NANOSLEEP, CLOCK_MONOTONIC, TIMER_ABSTIME, &abs, 0) != 0) {
        fail("clock_nanosleep abstime\n", 7);
    }

    // `times` returns the tick count since boot.
    i64 tms[4] = {0, 0, 0, 0};
    if (sys1(SYS_TIMES, tms) <= 0) {
        fail("times\n", 8);
    }

    // `getrusage` fills the whole struct, and `ru_maxrss` is in KiB.
    struct rusage_min ru;
    if (sys2(SYS_GETRUSAGE, RUSAGE_SELF, &ru) != 0 || ru.ru_maxrss <= 0) {
        fail("getrusage\n", 9);
    }

    if (sys0(SYS_SCHED_YIELD) != 0) {
        fail("sched_yield\n", 10);
    }

    // `sched_getaffinity` reports the host's online CPUs as a bitmask.
    u8 mask[128];
    for (unsigned i = 0; i < sizeof mask; i++) {
        mask[i] = 0;
    }
    i64 n = sys3(SYS_SCHED_GETAFFINITY, 0, sizeof mask, mask);
    if (n != (i64)sizeof mask) {
        fail("sched_getaffinity\n", 11);
    }
    int any = 0;
    for (unsigned i = 0; i < sizeof mask; i++) {
        any |= mask[i] != 0;
    }
    if (!any) {
        fail("sched_getaffinity empty\n", 12);
    }

    // `sysinfo` reports the host's uptime and memory.
    struct sysinfo_min si;
    if (sys1(SYS_SYSINFO, &si) != 0) {
        fail("sysinfo\n", 13);
    }
    if (si.uptime <= 0 || si.totalram == 0 || si.mem_unit != 1) {
        fail("sysinfo fields\n", 14);
    }

    // `prctl`'s name round-trips through cold's own copy.
    if (sys2(SYS_PRCTL, PR_SET_NAME, "coldtest") != 0) {
        fail("prctl set name\n", 15);
    }
    char name[16];
    for (unsigned i = 0; i < sizeof name; i++) {
        name[i] = 'x';
    }
    if (sys2(SYS_PRCTL, PR_GET_NAME, name) != 0 || !same(name, "coldtest")) {
        fail("prctl get name\n", 16);
    }
    if (sys2(SYS_PRCTL, PR_SET_NO_NEW_PRIVS, 1) != 0) {
        fail("prctl no_new_privs\n", 17);
    }
    if (sys2(SYS_PRCTL, PR_GET_DUMPABLE, 0) != 1) {
        fail("prctl dumpable\n", 18);
    }
    if (sys2(SYS_PRCTL, PR_SET_PDEATHSIG, 0) != 0) {
        fail("prctl pdeathsig\n", 19);
    }
    // An operation cold does not know is `EINVAL`, which is what Linux says.
    if (sys2(SYS_PRCTL, 0xdead, 0) != -EINVAL) {
        fail("prctl unknown\n", 20);
    }

    // The process identity is the host's.
    if (sys0(SYS_GETPPID) <= 0) {
        fail("getppid\n", 21);
    }
    if (sys1(SYS_GETPGID, 0) <= 0) {
        fail("getpgid\n", 22);
    }
    if (sys1(SYS_GETSID, 0) <= 0) {
        fail("getsid\n", 23);
    }

    // `membarrier`'s query answers "no command supported", which is valid.
    if (sys2(SYS_MEMBARRIER, MEMBARRIER_CMD_QUERY, 0) != 0) {
        fail("membarrier\n", 24);
    }

    // The two errors a `timespec` can produce are different ones, and each
    // syscall reports them its own way: `nanosleep` returns -errno, while
    // `clock_nanosleep` returns the number itself.
    if (sys2(SYS_NANOSLEEP, (void *)0x1000, 0) != -EFAULT) {
        fail("nanosleep bad pointer\n", 25);
    }
    struct timespec bad = {0, 1000000000};
    if (sys2(SYS_NANOSLEEP, &bad, 0) != -EINVAL) {
        fail("nanosleep bad nsec\n", 26);
    }
    if (sys4(SYS_CLOCK_NANOSLEEP, CLOCK_MONOTONIC, 0, &bad, 0) != EINVAL) {
        fail("clock_nanosleep bad nsec\n", 27);
    }
    if (sys4(SYS_CLOCK_NANOSLEEP, CLOCK_MONOTONIC, TIMER_ABSTIME, (void *)0x1000, 0) != EFAULT) {
        fail("clock_nanosleep bad pointer\n", 28);
    }

    puts_raw("timesys\n");
    exit_group(0);
    return 0;
}
