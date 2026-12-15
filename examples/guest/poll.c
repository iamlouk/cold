// `pipe2`, `ppoll` and `poll`: a pipe with the flags applied to both ends, and a
// poll that reports readiness and honours a timeout. `poll` takes an int-millisecond
// timeout instead of a `timespec` pointer. With a path argument the last case opens
// it through the layer stack (`--layer dir:...`) and polls the layer fd, which cold
// answers as always ready.
//
//   make -C tests build/poll.elf
#include "guest.h"

#define O_RDONLY 0
#define O_NONBLOCK 0o4000
#define O_CLOEXEC 0o2000000

// asm-generic has no `poll`; nr 7 is what x86-numbered userspace issues and cold
// answers it as an alias of `ppoll`.
#define SYS_POLL 7

#define POLLIN 0x001
#define POLLOUT 0x004
#define POLLNVAL 0x020

struct pollfd {
    i32 fd;
    short events;
    short revents;
};

int guest_main(u64 *stack) {
    u64 argc = stack[0];
    char **argv = (char **)&stack[1];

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

    // `poll` on an empty pipe with timeout 0 is a single non-blocking check: 0, nothing ready.
    p.fd = fds[0];
    p.events = POLLIN;
    p.revents = 0;
    if (sys3(SYS_POLL, &p, 1, 0) != 0 || p.revents != 0) {
        fail("poll empty\n", 18);
    }

    // One byte in, and `poll` reports POLLIN, same as `ppoll`.
    if (sys3(SYS_WRITE, fds[1], "z", 1) != 1) {
        fail("write z\n", 19);
    }
    p.revents = 0;
    if (sys3(SYS_POLL, &p, 1, 0) != 1 || (p.revents & POLLIN) == 0) {
        fail("poll readable\n", 20);
    }
    sys3(SYS_READ, fds[0], buf, 1);

    // A negative timeout waits forever, but a ready descriptor still returns at once.
    if (sys3(SYS_WRITE, fds[1], "w", 1) != 1) {
        fail("write w\n", 24);
    }
    p.revents = 0;
    if (sys3(SYS_POLL, &p, 1, -1) != 1 || (p.revents & POLLIN) == 0) {
        fail("poll forever ready\n", 25);
    }
    sys3(SYS_READ, fds[0], buf, 1);

    // A timeout with nothing ready returns 0 after roughly the timeout, measured with
    // the guest's monotonic clock. Slack at both ends so a coarse host clock cannot
    // flake it: the wait must not return early, and must not hang.
    struct timespec start, now;
    sys2(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, &start);
    p.revents = 0;
    if (sys3(SYS_POLL, &p, 1, 100) != 0 || p.revents != 0) {
        fail("poll timeout\n", 21);
    }
    sys2(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, &now);
    i64 elapsed_ms =
        (now.tv_sec - start.tv_sec) * 1000 + (now.tv_nsec - start.tv_nsec) / 1000000;
    if (elapsed_ms < 50 || elapsed_ms > 5000) {
        fail("poll timeout elapsed\n", 22);
    }
    puts_raw("poll timeout ok\n");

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
    gone.revents = 0;
    if (sys3(SYS_POLL, &gone, 1, 0) != 0 || gone.revents != POLLNVAL) {
        fail("poll nval\n", 23);
    }

    // With a path argument the fd comes from the layer stack (`--layer dir:...`), not
    // the host. A regular file is always ready on Linux, so `poll` on it reports the
    // requested events at once — the generous timeout proves the wait did not block.
    if (argc >= 2) {
        i32 fd = (i32)sys4(SYS_OPENAT, AT_FDCWD, argv[1], O_RDONLY, 0);
        if (fd < 0) {
            fail("openat layer\n", 26);
        }
        struct pollfd lf = {fd, POLLIN, 0};
        if (sys3(SYS_POLL, &lf, 1, 60000) != 1 || (lf.revents & POLLIN) == 0) {
            fail("poll layer\n", 27);
        }
        puts_raw("poll layer ok\n");
        sys1(SYS_CLOSE, fd);
    }

    puts_raw("poll\n");
    exit_group(0);
    return 0;
}
