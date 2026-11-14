// A guest that uses the file descriptors cold hands it: open, read, write,
// lseek, fstat, dup, close. The path comes from argv[1], so the test can point
// it at a scratch file.
//
// Every one of these is a Linux syscall that cold translates to a Darwin one,
// and the descriptor the guest sees is a number in cold's table, not a host
// descriptor. `close(fd)` at the end is the interesting one: the guest's 1 is a
// `dup` of the host's, so closing it must not take the loader's stdout with it.
//
//   S=examples/sysroot
//   clang --target=aarch64-linux-gnu -O1 -fuse-ld=lld -pie -nostartfiles \
//         -nodefaultlibs -isystem $S/usr/include \
//         -isystem $S/usr/include/aarch64-linux-gnu \
//         -o fileio fileio.c examples/asm/glibcstart_aarch64.s -L$S/lib -lc
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 2) {
        printf("usage: fileio <path>\n");
        return 2;
    }
    const char *path = argv[1];

    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        printf("open failed\n");
        return 1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        printf("fstat failed\n");
        return 1;
    }
    printf("size=%lld\n", (long long)st.st_size);
    printf("regular=%d\n", S_ISREG(st.st_mode) ? 1 : 0);

    // `stat` by path is the other half of `newfstatat`: glibc's `fstat` is
    // `newfstatat(fd, "", &st, AT_EMPTY_PATH)`, and this one resolves a name.
    struct stat byname;
    if (stat(path, &byname) != 0) {
        printf("stat failed\n");
        return 1;
    }
    printf("same=%d\n", byname.st_size == st.st_size && byname.st_ino == st.st_ino);

    char buf[64];
    ssize_t n = read(fd, buf, sizeof buf - 1);
    if (n < 0) {
        printf("read failed\n");
        return 1;
    }
    buf[n] = 0;
    printf("read=%s\n", buf);

    // lseek back to the start and read the same bytes again.
    if (lseek(fd, 0, SEEK_SET) != 0) {
        printf("lseek failed\n");
        return 1;
    }
    char again[64];
    ssize_t m = read(fd, again, sizeof again - 1);
    printf("reread=%d\n", m == n && memcmp(buf, again, (size_t)n) == 0);

    // dup shares the file offset with the original, so it gets a new number.
    int copy = dup(fd);
    if (copy < 0) {
        printf("dup failed\n");
        return 1;
    }
    printf("dup=%d\n", copy != fd);
    close(copy);
    close(fd);

    // A descriptor the guest closed is gone, and the guest's own stdout still
    // works: the two number spaces are separate.
    printf("closed=%d\n", read(fd, buf, 1) < 0);

    // The number `close` freed is the number the next `open` gets back, which is
    // what makes the table a table rather than a counter.
    int reused = open(path, O_RDONLY);
    printf("reused=%d\n", reused == fd);
    close(reused);
    return 0;
}
