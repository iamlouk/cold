// The host reference for iobench.c: the same fixed-count read/write loops, but
// compiled for the host (macOS arm64) and run natively, with real syscalls.
// bench.sh builds it with the host clang and runs it with the same data file.
//
//   clang -O1 -o bench_hostio hostio.c && ./bench_hostio <data-file>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

#define MIB (1024 * 1024)
#define WRITES_1M 64
#define WRITES_4K 16384

static uint8_t buf[MIB];

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static volatile uint64_t sink;

int main(int argc, char **argv) {
    const char *tag = argc >= 2 ? argv[1] : "host";
    const char *path = argc >= 3 ? argv[2] : "/dev/null";
    for (int i = 0; i < MIB; i++) {
        buf[i] = (uint8_t)i;
    }
    int wfd = open("/dev/null", O_WRONLY);
    int rfd = open(path, O_RDONLY);
    uint64_t t0, t1;

    t0 = now_ns();
    for (int i = 0; i < WRITES_1M; i++) {
        sink += (uint64_t)write(wfd, buf, MIB);
    }
    t1 = now_ns();
    printf("BENCH %s io_write_1mib_ns %llu\n", tag, (unsigned long long)(t1 - t0));

    t0 = now_ns();
    for (int i = 0; i < WRITES_4K; i++) {
        sink += (uint64_t)write(wfd, buf, 4096);
    }
    t1 = now_ns();
    printf("BENCH %s io_write_4k_ns %llu\n", tag, (unsigned long long)(t1 - t0));

    t0 = now_ns();
    for (int i = 0; i < WRITES_1M; i++) {
        sink += (uint64_t)read(rfd, buf, MIB);
    }
    t1 = now_ns();
    printf("BENCH %s io_read_1mib_ns %llu\n", tag, (unsigned long long)(t1 - t0));

    lseek(rfd, 0, SEEK_SET);
    t0 = now_ns();
    for (int i = 0; i < WRITES_4K; i++) {
        sink += (uint64_t)read(rfd, buf, 4096);
    }
    t1 = now_ns();
    printf("BENCH %s io_read_4k_ns %llu\n", tag, (unsigned long long)(t1 - t0));

    printf("sink %llu\n", (unsigned long long)sink);
    return 0;
}
