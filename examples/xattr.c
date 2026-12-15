// The xattr family: setxattr/getxattr/listxattr/removexattr and the fd-based
// variants. Darwin has the same calls with extra `position`/`options` arguments,
// so cold translates; the errno numbers differ too (Darwin's ENOATTR is Linux's
// ENODATA), which the missing-attribute case pins.
//
// The sysroot has no <sys/xattr.h>, so the numbers and constants are spelled out:
// asm-generic's syscall numbers, Linux's flag values, and the errno numbers.
#include <fcntl.h>
#include <stdio.h>
#include <string.h>

#include <unistd.h>

#define SYS_SETXATTR 5
#define SYS_GETXATTR 8
#define SYS_LISTXATTR 11
#define SYS_REMOVEXATTR 14
#define SYS_FGETXATTR 10
#define SYS_FLISTXATTR 13
#define SYS_FREMOVEXATTR 16
#define SYS_LGETXATTR 9

#define XATTR_CREATE 1
#define XATTR_REPLACE 2

#define ENODATA 61
#define EEXIST 17
#define ENOENT 2
#define ERANGE 34

#define AT_FDCWD (-100)

extern long syscall(long n, ...);
extern int *__errno_location(void);

// memmem without _GNU_SOURCE: is `needle` a substring of the first `n` bytes?
static const void *contains(const void *hay, long n, const void *needle, long m) {
    const char *h = hay;
    const char *nd = needle;
    for (long i = 0; i + m <= n; i++)
        if (memcmp(h + i, nd, m) == 0) return h + i;
    return NULL;
}

static long setxattr(const char *path, const char *name, const void *v, unsigned long size, int flags) {
    return syscall(SYS_SETXATTR, (long)path, (long)name, (long)v, size, flags, 0);
}
static long getxattr(const char *path, const char *name, void *v, unsigned long size) {
    return syscall(SYS_GETXATTR, (long)path, (long)name, (long)v, size, 0, 0);
}
static long lgetxattr(const char *path, const char *name, void *v, unsigned long size) {
    return syscall(SYS_LGETXATTR, (long)path, (long)name, (long)v, size, 0, 0);
}
static long listxattr(const char *path, char *list, unsigned long size) {
    return syscall(SYS_LISTXATTR, (long)path, (long)list, size, 0, 0, 0);
}
static long removexattr(const char *path, const char *name) {
    return syscall(SYS_REMOVEXATTR, (long)path, (long)name, 0, 0, 0, 0);
}
static long fgetxattr(int fd, const char *name, void *v, unsigned long size) {
    return syscall(SYS_FGETXATTR, fd, (long)name, (long)v, size, 0, 0);
}
static long flistxattr(int fd, char *list, unsigned long size) {
    return syscall(SYS_FLISTXATTR, fd, (long)list, size, 0, 0, 0);
}
static long fremovexattr(int fd, const char *name) {
    return syscall(SYS_FREMOVEXATTR, fd, (long)name, 0, 0, 0, 0);
}

#define CHECK(label, cond) printf("%s=%d\n", label, (cond) ? 1 : 0)

int main(int argc, char **argv) {
    char path[256];
    snprintf(path, sizeof path, "%s/xattr-target.txt", argv[1]);
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        printf("open failed\n");
        return 1;
    }
    write(fd, "x", 1);

    const char *name = "user.test";
    const char *value = "cold";

    CHECK("set", setxattr(path, name, value, 4, 0) == 0);
    // XATTR_CREATE on an existing attribute is EEXIST, as on Linux.
    *__errno_location() = 0;
    CHECK("create_eexist", setxattr(path, name, value, 4, XATTR_CREATE) == -1 &&
                              *__errno_location() == EEXIST);

    char buf[64];
    long n = getxattr(path, name, buf, sizeof buf);
    CHECK("get", n == 4 && memcmp(buf, value, 4) == 0);

    // The fd-based variant sees the same attribute.
    n = fgetxattr(fd, name, buf, sizeof buf);
    CHECK("fget", n == 4 && memcmp(buf, value, 4) == 0);

    // A missing attribute is ENODATA on Linux (Darwin's ENOATTR, translated).
    *__errno_location() = 0;
    CHECK("get_missing_enodata",
          getxattr(path, "user.absent", buf, sizeof buf) == -1 && *__errno_location() == ENODATA);
    CHECK("lget_missing_enodata",
          lgetxattr(path, "user.absent", buf, sizeof buf) == -1 && *__errno_location() == ENODATA);

    // listxattr returns the NUL-separated names; flistxattr on the fd agrees.
    char list[128];
    n = listxattr(path, list, sizeof list);
    CHECK("list", n > 0 && contains(list, n, name, strlen(name)) != NULL);
    char flist[128];
    long fn = flistxattr(fd, flist, sizeof flist);
    CHECK("flist", fn == n && memcmp(flist, list, n) == 0);

    // The standard size probes: size 0 (NULL buffer) returns the needed length on
    // Linux, and a too-small buffer is ERANGE, never a partial copy.
    CHECK("list_probe", listxattr(path, (char *)0, 0) == n);
    CHECK("flist_probe", flistxattr(fd, (char *)0, 0) == n);
    CHECK("get_probe", getxattr(path, name, (char *)0, 0) == 4);
    *__errno_location() = 0;
    CHECK("get_erange", getxattr(path, name, buf, 1) == -1 && *__errno_location() == ERANGE);
    *__errno_location() = 0;
    CHECK("fget_erange", fgetxattr(fd, name, buf, 1) == -1 && *__errno_location() == ERANGE);
    *__errno_location() = 0;
    CHECK("list_erange", listxattr(path, list, 1) == -1 && *__errno_location() == ERANGE);

    CHECK("remove", removexattr(path, name) == 0);
    *__errno_location() = 0;
    CHECK("get_after_remove",
          getxattr(path, name, buf, sizeof buf) == -1 && *__errno_location() == ENODATA);

    // The fd-based remove works too: set again, fremovexattr, then a get fails.
    CHECK("set_again", setxattr(path, name, value, 4, 0) == 0);
    CHECK("fremove", fremovexattr(fd, name) == 0);
    *__errno_location() = 0;
    CHECK("fget_after_fremove",
          fgetxattr(fd, name, buf, sizeof buf) == -1 && *__errno_location() == ENODATA);

    // A missing path is ENOENT, same number on both.
    *__errno_location() = 0;
    CHECK("get_enoent",
          getxattr("/no/such/file", name, buf, sizeof buf) == -1 && *__errno_location() == ENOENT);

    close(fd);
    return 0;
}
