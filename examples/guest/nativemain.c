// A guest that calls three symbols cold implements itself, and checks that it got
// cold's answer rather than the library's.
//
// `libnative.so` defines `pthread_self`, `getpid` and `gettid` to return 0xdead,
// 0xbeef and 0xcafe. cold's `NATIVE_SYMBOLS` table overrides all three at
// relocation time, so each call must return the real value instead:
//
//   pthread_self()  the thread pointer, which the guest also reads directly
//                   through `mrs tpidr_el0` (rewritten to an `adrp` at load)
//   getpid()        the host pid, which the `getpid` syscall also returns
//   gettid()        the guest tid, which the `gettid` syscall also returns
//
// Every comparison is against the syscall or the register, so a wrong value from
// cold fails just as loudly as the library's.
#include "guest.h"

// The library's definitions, which cold must override.
extern unsigned long pthread_self(void);
extern int getpid(void);
extern int gettid(void);

int guest_main(u64 *stack) {
    (void)stack;

    u64 tp;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tp));
    if (pthread_self() != tp) {
        fail("pthread_self\n", 1);
    }
    if ((u64)(i64)getpid() != (u64)sys_getpid()) {
        fail("getpid\n", 2);
    }
    if ((u64)(i64)gettid() != (u64)sys_gettid()) {
        fail("gettid\n", 3);
    }

    puts_raw("native\n");
    exit_group(0);
    return 0;
}
