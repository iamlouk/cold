// Guest read/write throughput: fixed counts of fixed-size read()/write() calls,
// printed as `BENCH <tag> io_<kind> <total_ns>`. bench.sh turns the medians into
// MiB/s (it knows the op count and chunk size). hostio.c is the same bench built
// for the host, so guest-vs-host is one table.
//
//   write: 64 x 1 MiB and 16384 x 4 KiB to /dev/null
//   read:  64 x 1 MiB and 16384 x 4 KiB from the file named by argv[2]
//   writev/readv: same totals split into iovecs (8 x 128 KiB, 4 x 1 KiB)
#include "guest.h"

#define O_RDONLY 0
#define O_WRONLY 1

#define SYS_READV 65

#define MIB (1024 * 1024)
#define WRITES_1M 64
#define WRITES_4K 16384

static u8 buf[MIB];

// writev/readv iovecs over `buf`: 8 x 128 KiB for the 1 MiB pass, 4 x 1 KiB for 4 KiB.
struct iov { u64 base; u64 len; };
static struct iov iov8[8];
static struct iov iov4[4];

static u64 now_ns(void) {
    struct timespec ts;
    sys2(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, (i64)&ts);
    return (u64)ts.tv_sec * 1000000000ull + (u64)ts.tv_nsec;
}

static int dec(char *p, u64 v) {
    char tmp[24];
    int n = 0;
    do {
        tmp[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    for (int i = 0; i < n; i++) {
        p[i] = tmp[n - 1 - i];
    }
    return n;
}

static int text(char *p, const char *s) {
    int n = 0;
    while (*s) {
        p[n++] = *s++;
    }
    return n;
}

static void report(const char *tag, const char *name, u64 t0, u64 t1) {
    char b[128];
    int n = 0;
    n += text(b + n, "BENCH ");
    n += text(b + n, tag);
    n += text(b + n, " ");
    n += text(b + n, name);
    n += text(b + n, " ");
    n += dec(b + n, t1 - t0);
    n += text(b + n, "\n");
    sys3(SYS_WRITE, 1, (i64)b, n);
}

static volatile u64 sink;

int guest_main(u64 *stack) {
    u64 argc = stack[0];
    char **argv = (char **)&stack[1];
    const char *tag = argc >= 2 ? argv[1] : "?";
    const char *path = argc >= 3 ? argv[2] : "/dev/null";

    volatile u8 *p = buf;
    for (int i = 0; i < MIB; i++) {
        p[i] = (u8)i;
    }
    for (int i = 0; i < 8; i++) {
        iov8[i].base = (u64)&buf[i * (MIB / 8)];
        iov8[i].len = MIB / 8;
    }
    for (int i = 0; i < 4; i++) {
        iov4[i].base = (u64)&buf[i * 1024];
        iov4[i].len = 1024;
    }
    i64 wfd = sys4(SYS_OPENAT, AT_FDCWD, (i64) "/dev/null", O_WRONLY, 0);
    i64 rfd = sys4(SYS_OPENAT, AT_FDCWD, (i64)path, O_RDONLY, 0);

    u64 t0, t1;
    t0 = now_ns();
    for (int i = 0; i < WRITES_1M; i++) {
        sink += (u64)sys3(SYS_WRITE, wfd, (i64)buf, MIB);
    }
    t1 = now_ns();
    report(tag, "io_write_1mib_ns", t0, t1);

    t0 = now_ns();
    for (int i = 0; i < WRITES_4K; i++) {
        sink += (u64)sys3(SYS_WRITE, wfd, (i64)buf, 4096);
    }
    t1 = now_ns();
    report(tag, "io_write_4k_ns", t0, t1);

    t0 = now_ns();
    for (int i = 0; i < WRITES_1M; i++) {
        sink += (u64)sys3(SYS_READ, rfd, (i64)buf, MIB);
    }
    t1 = now_ns();
    report(tag, "io_read_1mib_ns", t0, t1);

    sys3(SYS_LSEEK, rfd, 0, 0); // rewind for the 4 KiB pass (SEEK_SET)
    t0 = now_ns();
    for (int i = 0; i < WRITES_4K; i++) {
        sink += (u64)sys3(SYS_READ, rfd, (i64)buf, 4096);
    }
    t1 = now_ns();
    report(tag, "io_read_4k_ns", t0, t1);

    t0 = now_ns();
    for (int i = 0; i < WRITES_1M; i++) {
        sink += (u64)sys3(SYS_WRITEV, wfd, (i64)iov8, 8);
    }
    t1 = now_ns();
    report(tag, "io_writev_1mib_ns", t0, t1);

    t0 = now_ns();
    for (int i = 0; i < WRITES_4K; i++) {
        sink += (u64)sys3(SYS_WRITEV, wfd, (i64)iov4, 4);
    }
    t1 = now_ns();
    report(tag, "io_writev_4k_ns", t0, t1);

    sys3(SYS_LSEEK, rfd, 0, 0); // rewind for the readv passes
    t0 = now_ns();
    for (int i = 0; i < WRITES_1M; i++) {
        sink += (u64)sys3(SYS_READV, rfd, (i64)iov8, 8);
    }
    t1 = now_ns();
    report(tag, "io_readv_1mib_ns", t0, t1);

    sys3(SYS_LSEEK, rfd, 0, 0);
    t0 = now_ns();
    for (int i = 0; i < WRITES_4K; i++) {
        sink += (u64)sys3(SYS_READV, rfd, (i64)iov4, 4);
    }
    t1 = now_ns();
    report(tag, "io_readv_4k_ns", t0, t1);

    exit_group((int)(sink & 1));
    return 0;
}
