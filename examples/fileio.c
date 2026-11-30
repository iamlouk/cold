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

// `dup3` is `_GNU_SOURCE` in glibc, and this sysroot's headers do not offer it.
int dup3(int oldfd, int newfd, int flags);

// `<dirent.h>` pulls in `linux/limits.h`, which this sysroot does not ship, so
// the interface is declared here. `struct dirent` is a stable ABI.
typedef struct __dirstream DIR;
struct dirent {
    unsigned long d_ino;
    long d_off;
    unsigned short d_reclen;
    unsigned char d_type;
    char d_name[256];
};
extern DIR *opendir(const char *name);
extern struct dirent *readdir(DIR *dirp);
extern int closedir(DIR *dirp);
extern void rewinddir(DIR *dirp);
extern long telldir(DIR *dirp);
extern void seekdir(DIR *dirp, long loc);
extern int dirfd(DIR *dirp);
#define DT_DIR 4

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

    // `fcntl`: Darwin numbers the commands differently from `F_GETOWN` on, and
    // `F_GETFL` has to answer with Linux `O_*` bits rather than Darwin's.
    int f = open(path, O_RDONLY);
    printf("getfd=%d\n", fcntl(f, F_GETFD));
    printf("setfd=%d\n", fcntl(f, F_SETFD, FD_CLOEXEC));
    printf("getfd after=%d\n", fcntl(f, F_GETFD));
    printf("getfl=%d\n", fcntl(f, F_GETFL) == O_RDONLY);
    printf("setfl=%d\n", fcntl(f, F_SETFL, O_NONBLOCK));
    printf("getfl nonblock=%d\n", fcntl(f, F_GETFL) == (O_RDONLY | O_NONBLOCK));

    // `F_DUPFD` puts the copy at the lowest free number at or above its
    // argument, and the copy shares the file offset.
    int high = fcntl(f, F_DUPFD, 20);
    printf("dupfd=%d\n", high >= 20);
    char dupbuf[64];
    ssize_t d = read(high, dupbuf, sizeof dupbuf - 1);
    printf("dupfd read=%d\n", d == n);
    close(high);

    int cloexec = fcntl(f, F_DUPFD_CLOEXEC, 0);
    printf("dupfd_cloexec=%d\n", cloexec >= 0 && (fcntl(cloexec, F_GETFD) & FD_CLOEXEC));
    close(cloexec);

    // `dup3` is `dup2` with a flags word, and `O_CLOEXEC` is the only flag. The
    // copy is a fresh host descriptor, so the flag has to be set on it: `dup`
    // does not carry `FD_CLOEXEC` over.
    int d3 = dup3(f, 30, O_CLOEXEC);
    printf("dup3=%d\n", d3 == 30);
    printf("dup3 cloexec=%d\n", (fcntl(d3, F_GETFD) & FD_CLOEXEC) != 0);
    close(d3);

    // A command cold does not implement is refused rather than answered wrongly.
    printf("unknown=%d\n", fcntl(f, 9999, 0) < 0);
    close(f);

    // `getdents64` through glibc's `opendir`/`readdir`. Darwin has neither
    // `getdents64` nor `getdirentries64` on arm64, so cold reads the whole
    // listing with `fdopendir`/`readdir` and re-serialises it as Linux records.
    if (argc >= 3) {
        DIR *d = opendir(argv[2]);
        if (!d) {
            printf("opendir failed\n");
            return 1;
        }
        int files = 0, dirs = 0;
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            if (e->d_name[0] == '.') {
                continue;
            }
            if (e->d_type == DT_DIR) {
                dirs++;
            } else {
                files++;
            }
        }
        printf("listed files=%d dirs=%d\n", files, dirs);

        // `rewinddir` is `lseek(fd, 0, SEEK_SET)`, which has to rewind the cached
        // listing rather than the host's descriptor.
        rewinddir(d);
        int again = 0;
        while ((e = readdir(d)) != NULL) {
            again++;
        }
        printf("rewound=%d\n", again > 0);

        // `telldir`/`seekdir`: glibc's telldir hands back the last record's `d_off`
        // and seekdir is `lseek(fd, loc, SEEK_SET)`. cold's cookies are byte offsets
        // into its cached stream, so the round trip has to land on the same record.
        rewinddir(d);
        e = readdir(d);
        long loc = telldir(d);
        e = readdir(d);
        char second[256] = {0};
        int seekok = 0;
        if (e) {
            strncpy(second, e->d_name, sizeof second - 1);
            seekdir(d, loc);
            e = readdir(d);
            seekok = e && strcmp(e->d_name, second) == 0;
        }
        printf("seekdir=%d\n", seekok);
        // A raw `lseek(fd, 0, SEEK_CUR)` on the dir fd reads the cached cursor, not
        // the host descriptor's (the whole listing was read on a copy).
        printf("cur0=%d\n", lseek(dirfd(d), 0, SEEK_CUR) >= 0);
        rewinddir(d);
        printf("rewind0=%d\n", lseek(dirfd(d), 0, SEEK_CUR) == 0);
        closedir(d);
    }
    return 0;
}
