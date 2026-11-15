// Syscalls Linux has and Darwin does not: the guest gets `ENOSYS` and a warning,
// not a dead loader. A number that is not a syscall at all still aborts, which
// is what `badsys.c` covers.
//
//   make -C tests build/nosys.elf
#include "guest.h"

#define SYS_EVENTFD2 19
#define SYS_EPOLL_CREATE1 20
#define SYS_SOCKET 198
#define SYS_INOTIFY_INIT1 26

int guest_main(u64 *stack) {
    (void)stack;

    if (sys2(SYS_EVENTFD2, 0, 0) != -ENOSYS) {
        fail("eventfd2\n", 1);
    }
    if (sys1(SYS_EPOLL_CREATE1, 0) != -ENOSYS) {
        fail("epoll_create1\n", 2);
    }
    if (sys3(SYS_SOCKET, 2, 1, 0) != -ENOSYS) {
        fail("socket\n", 3);
    }
    if (sys1(SYS_INOTIFY_INIT1, 0) != -ENOSYS) {
        fail("inotify_init1\n", 4);
    }

    puts_raw("nosys\n");
    exit_group(0);
    return 0;
}
