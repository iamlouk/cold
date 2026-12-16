// Vectored and positioned IO on a host fd: writev/pwrite64 write a pattern in
// pieces, readv/pread64 read it back (with an iovec split that is *not* the write's,
// so the distribution across iovecs is really exercised), and the bytes are checked.
// On host-mapped backends (native, hvf) these go zero-copy — the host call reads and
// writes the guest's buffers directly, pinned — so this pins their observable behavior.
// readv used to answer ENOSYS everywhere; on host-mapped backends it now works.
// argv[1] is the scratch file.
#include "guest.h"

#define O_RDWR 2
#define O_CREAT 0x40
#define O_TRUNC 0x200

#define SYS_READV 65
#define SYS_PREAD64 67
#define SYS_PWRITE64 68

#define N 4096

struct iov {
    u64 base;
    u64 len;
};

static char wbuf[N];
static char rbuf[N];

int guest_main(u64 *stack) {
    u64 argc = stack[0];
    char **argv = (char **)&stack[1];
    if (argc < 2) {
        fail("no file\n", 1);
    }
    for (int i = 0; i < N; i++) {
        wbuf[i] = (char)(i * 31 + 7);
    }
    i64 fd = sys4(SYS_OPENAT, AT_FDCWD, (i64)argv[1], O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        fail("bad open\n", 1);
    }
    // writev: two iovecs of unequal size.
    struct iov wiov[2] = {{(u64)wbuf, 1000}, {(u64)&wbuf[1000], N - 1000}};
    if (sys3(SYS_WRITEV, fd, (i64)wiov, 2) != N) {
        fail("bad writev\n", 1);
    }
    // pwrite64: a second copy at offset N.
    if (sys4(SYS_PWRITE64, fd, (i64)wbuf, N, N) != N) {
        fail("bad pwrite64\n", 1);
    }
    // readv: a different split (1500 / rest) over the first copy.
    struct iov riov[2] = {{(u64)rbuf, 1500}, {(u64)&rbuf[1500], N - 1500}};
    if (sys3(SYS_READV, fd, (i64)riov, 2) != N) {
        fail("bad readv\n", 1);
    }
    for (int i = 0; i < N; i++) {
        if (rbuf[i] != (char)(i * 31 + 7)) {
            fail("bad vectored data\n", 1);
        }
    }
    // pread64 at offset N reads the pwrite64 copy back.
    if (sys4(SYS_PREAD64, fd, (i64)rbuf, N, N) != N) {
        fail("bad pread64\n", 1);
    }
    for (int i = 0; i < N; i++) {
        if (rbuf[i] != (char)(i * 31 + 7)) {
            fail("bad positioned data\n", 1);
        }
    }
    // A bad iovec pointer is EFAULT (-14) with nothing written.
    struct iov bad[1] = {{0x10, 16}};
    if (sys3(SYS_WRITEV, fd, (i64)bad, 1) != -14) {
        fail("bad writev pointer not EFAULT\n", 1);
    }
    sys1(SYS_CLOSE, fd);
    puts_raw("iov ok\n");
    exit_group(0);
    return 0;
}
