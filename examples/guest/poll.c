// `pipe2` and `ppoll`: a pipe with the flags applied to both ends, and a poll
// that reports readiness and honours a timeout.
//
//   make -C tests build/poll.elf
#include "guest.h"

#define O_NONBLOCK 0o4000
#define O_CLOEXEC 0o2000000

#define POLLIN 0x001
#define POLLOUT 0x004
#define POLLNVAL 0x020

struct pollfd {
    i32 fd;
    short events;
    short revents;
};

int guest_main(u64 *stack) {
    (void)stack;

    // `pipe2` with `O_CLOEXEC`: both ends exist and both carry the flag.
    i32 fds[2] = {-1, -1};
    if (sys2(SYS_PIPE2, fds, O_CLOEXEC) != 0) {
        fail("pipe2\n", 1);
    }
    if (fds[0] < 0 || fds[1] < 0 || fds[0] == fds[1]) {
        fail("pipe2 fds\n", 2);
    }
    // `F_GETFD` is 1 and `FD_CLOEXEC` is 1 on both systems.
    if (sys3(SYS_FCNTL, fds[0], 1, 0) != 1 || sys3(SYS_FCNTL, fds[1], 1, 0) != 1) {
        fail("pipe2 cloexec\n", 3);
    }

    // An empty pipe is not readable, and a zero timeout returns at once.
    struct pollfd p = {fds[0], POLLIN, 0};
    struct timespec zero = {0, 0};
    if (sys5(SYS_PPOLL, &p, 1, &zero, 0, 0) != 0 || p.revents != 0) {
        fail("ppoll empty\n", 4);
    }

    // One byte in, and the read end reports `POLLIN`.
    if (sys3(SYS_WRITE, fds[1], "x", 1) != 1) {
        fail("write\n", 5);
    }
    p.revents = 0;
    if (sys5(SYS_PPOLL, &p, 1, &zero, 0, 0) != 1 || (p.revents & POLLIN) == 0) {
        fail("ppoll readable\n", 6);
    }

    // The write end is always ready.
    struct pollfd w = {fds[1], POLLOUT, 0};
    if (sys5(SYS_PPOLL, &w, 1, &zero, 0, 0) != 1 || (w.revents & POLLOUT) == 0) {
        fail("ppoll writable\n", 7);
    }

    char buf[4];
    if (sys3(SYS_READ, fds[0], buf, 1) != 1 || buf[0] != 'x') {
        fail("read\n", 8);
    }

    // A timeout with nothing ready returns zero, and does not hang.
    struct timespec ms = {0, 1000000};
    p.revents = 0;
    if (sys5(SYS_PPOLL, &p, 1, &ms, 0, 0) != 0) {
        fail("ppoll timeout\n", 9);
    }

    // A timeout pointer outside every mapping is `EFAULT`, not `EINVAL`: the
    // guest asked a question about memory, and the answer names the memory.
    if (sys5(SYS_PPOLL, &p, 1, (void *)0x1000, 0, 0) != -EFAULT) {
        fail("ppoll bad timeout\n", 17);
    }

    // A null timeout means "wait forever", which must still return at once when
    // the descriptor is ready.
    if (sys3(SYS_WRITE, fds[1], "y", 1) != 1) {
        fail("write again\n", 10);
    }
    p.revents = 0;
    if (sys5(SYS_PPOLL, &p, 1, 0, 0, 0) != 1) {
        fail("ppoll null timeout\n", 11);
    }
    sys3(SYS_READ, fds[0], buf, 1);

    if (sys1(SYS_CLOSE, fds[0]) != 0 || sys1(SYS_CLOSE, fds[1]) != 0) {
        fail("close\n", 12);
    }

    // `O_NONBLOCK` on both ends: a read on an empty pipe is `EAGAIN`.
    i32 nb[2] = {-1, -1};
    if (sys2(SYS_PIPE2, nb, O_NONBLOCK) != 0) {
        fail("pipe2 nonblock\n", 13);
    }
    if (sys3(SYS_READ, nb[0], buf, 1) != -EAGAIN) {
        fail("pipe2 nonblock read\n", 14);
    }
    sys1(SYS_CLOSE, nb[0]);
    sys1(SYS_CLOSE, nb[1]);

    // An unknown flag is `EINVAL`, not a silently ignored bit.
    i32 bad[2] = {-1, -1};
    if (sys2(SYS_PIPE2, bad, 0x10000) != -EINVAL) {
        fail("pipe2 bad flag\n", 15);
    }

    // A descriptor the guest does not have is `POLLNVAL`, and does not count as
    // ready.
    struct pollfd gone = {999, POLLIN, 0};
    if (sys5(SYS_PPOLL, &gone, 1, &zero, 0, 0) != 0 || gone.revents != POLLNVAL) {
        fail("ppoll nval\n", 16);
    }

    puts_raw("poll\n");
    exit_group(0);
    return 0;
}
