// `mknodat`: Darwin 13+ has the call, so cold forwards it after translating the
// `dev_t` encoding; the `S_IF*` type bits and permission bits agree, so `mode`
// passes through. A regular file and a FIFO are the two userspace-usable types.
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

#define SYS_MKNODAT 33
#define AT_FDCWD (-100)
#define S_IFIFO 0x1000
#define S_IFREG 0x8000
#define EEXIST 17
#define EBADF 9

extern long syscall(long n, ...);
extern int *__errno_location(void);

static long mknod_at(int dirfd, const char *path, unsigned int mode, unsigned long dev) {
    return syscall(SYS_MKNODAT, dirfd, (long)path, mode, dev, 0, 0);
}

int main(int argc, char **argv) {
    char reg[256], fifo[256];
    snprintf(reg, sizeof reg, "%s/reg-node", argv[1]);
    snprintf(fifo, sizeof fifo, "%s/fifo-node", argv[1]);

    // A regular file node, like `mknod name` with S_IFREG.
    long r = mknod_at(AT_FDCWD, reg, S_IFREG | 0644, 0);
    struct stat st;
    int ok = r == 0 && stat(reg, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0644;
    printf("reg=%d\n", ok ? 1 : 0);

    // A FIFO. dev 0 is fine for both — no device numbers involved.
    r = mknod_at(AT_FDCWD, fifo, S_IFIFO | 0644, 0);
    ok = r == 0 && stat(fifo, &st) == 0 && S_ISFIFO(st.st_mode);
    printf("fifo=%d\n", ok ? 1 : 0);

    // mknod on an existing path is EEXIST, as on Linux.
    *__errno_location() = 0;
    r = mknod_at(AT_FDCWD, reg, S_IFREG | 0644, 0);
    printf("eexist=%d\n", r == -1 && *__errno_location() == EEXIST ? 1 : 0);

    // A bad dirfd is EBADF.
    *__errno_location() = 0;
    r = mknod_at(9999, reg, S_IFREG | 0644, 0);
    printf("ebadf=%d\n", r == -1 && *__errno_location() == EBADF ? 1 : 0);
    return 0;
}
