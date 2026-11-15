// The file metadata and mutation syscalls: `mkdirat`, `unlinkat`, `symlinkat`,
// `linkat`, `renameat`/`renameat2`, `faccessat`, `chdir`/`fchdir`, `fchmod`/
// `fchmodat`, `fchown`/`fchownat`, `utimensat`, `statfs`/`fstatfs`, `umask`,
// `ftruncate`, `fsync`, `pread64`/`pwrite64`.
//
//   make -C tests build/fsops.elf
//   build/fsops.elf <empty-dir>
#include "guest.h"

#define O_RDONLY 0
#define O_RDWR 2
#define O_CREAT 0o100
#define O_TRUNC 0o1000

// Linux's `struct stat`, 128 bytes. The whole thing, not just the fields this
// fixture reads: `fstat` writes all of it, and a short struct is a buffer
// overflow that lands on whatever the compiler put next.
struct stat_min {
    u64 st_dev;
    u64 st_ino;
    u32 st_mode;
    u32 st_nlink;
    u32 st_uid;
    u32 st_gid;
    u64 st_rdev;
    u64 __pad1;
    i64 st_size;
    u32 st_blksize;
    u32 __pad2;
    i64 st_blocks;
    i64 st_atim[2];
    i64 st_mtim[2];
    i64 st_ctim[2];
    u32 __unused4;
    u32 __unused5;
};

// Linux's `struct statfs`, 120 bytes.
struct statfs_min {
    i64 f_type;
    i64 f_bsize;
    i64 f_blocks;
    i64 f_bfree;
    i64 f_bavail;
    i64 f_files;
    i64 f_ffree;
    i32 f_fsid[2];
    i64 f_namelen;
    i64 f_frsize;
    i64 f_flags;
    i64 f_spare[4];
};

static u64 slen(const char *s) {
    u64 n = 0;
    while (s[n]) {
        n++;
    }
    return n;
}

// `dir` + "/" + `name`, into `out`.
static void join(char *out, const char *dir, const char *name) {
    u64 n = 0;
    while (*dir) {
        out[n++] = *dir++;
    }
    out[n++] = '/';
    while (*name) {
        out[n++] = *name++;
    }
    out[n] = 0;
}

static int same(const char *a, const char *b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

// True when `s` ends with `suffix`. `getcwd` returns the *resolved* path, and
// macOS resolves `/tmp` to `/private/tmp`, so comparing against the path the
// fixture was given would fail for a reason that has nothing to do with cold.
static int ends_with(const char *s, const char *suffix) {
    u64 n = slen(s), m = slen(suffix);
    if (m > n) {
        return 0;
    }
    return same(s + (n - m), suffix);
}

int guest_main(u64 *stack) {
    u64 argc = stack[0];
    char **argv = (char **)(stack + 1);
    if (argc < 2) {
        fail("usage: fsops <dir>\n", 1);
    }
    const char *dir = argv[1];

    char sub[512], file[512], link[512], hard[512], moved[512];
    join(sub, dir, "sub");
    join(file, sub, "f");
    join(link, sub, "link");
    join(hard, sub, "hard");
    join(moved, sub, "moved");

    // `mkdirat`, and `EEXIST` the second time.
    if (sys3(SYS_MKDIRAT, AT_FDCWD, sub, 0755) != 0) {
        fail("mkdirat\n", 2);
    }
    if (sys3(SYS_MKDIRAT, AT_FDCWD, sub, 0755) != -EEXIST) {
        fail("mkdirat eexist\n", 3);
    }

    // `pwrite64`/`pread64` do not move the descriptor's own offset, which is
    // what tells them apart from `write`/`read`.
    i64 fd = sys4(SYS_OPENAT, AT_FDCWD, file, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        fail("openat\n", 4);
    }
    if (sys4(SYS_PWRITE64, fd, "hello", 5, 0) != 5) {
        fail("pwrite64\n", 5);
    }
    char buf[8] = {0};
    if (sys4(SYS_PREAD64, fd, buf, 5, 0) != 5 || !same(buf, "hello")) {
        fail("pread64\n", 6);
    }
    // A non-zero offset, so a `pread64` that ignored it would read "hello"
    // again and pass the check above.
    char tail[8] = {0};
    if (sys4(SYS_PREAD64, fd, tail, 4, 1) != 4 || !same(tail, "ello")) {
        fail("pread64 offset\n", 41);
    }
    if (sys3(SYS_LSEEK, fd, 0, 1) != 0) {
        fail("pread64 moved the offset\n", 7);
    }

    // `ftruncate` and `fsync`.
    if (sys2(SYS_FTRUNCATE, fd, 2) != 0) {
        fail("ftruncate\n", 8);
    }
    struct stat_min st;
    if (sys2(SYS_FSTAT, fd, &st) != 0 || st.st_size != 2) {
        fail("ftruncate size\n", 9);
    }
    if (sys1(SYS_FSYNC, fd) != 0 || sys1(SYS_FDATASYNC, fd) != 0) {
        fail("fsync\n", 10);
    }

    // `fchmod` and `fchown`. `-1` means "leave this one alone" on Linux.
    if (sys2(SYS_FCHMOD, fd, 0600) != 0) {
        fail("fchmod\n", 11);
    }
    if (sys2(SYS_FSTAT, fd, &st) != 0 || (st.st_mode & 0777) != 0600) {
        fail("fchmod mode\n", 12);
    }
    if (sys3(SYS_FCHOWN, fd, -1, -1) != 0) {
        fail("fchown\n", 13);
    }
    if (sys5(SYS_FCHOWNAT, AT_FDCWD, file, -1, -1, 0) != 0) {
        fail("fchownat\n", 14);
    }
    if (sys3(SYS_FCHMODAT, AT_FDCWD, file, 0644) != 0) {
        fail("fchmodat\n", 15);
    }

    // `fstatfs` on the open descriptor, and `statfs` on the directory.
    struct statfs_min fs;
    if (sys2(SYS_FSTATFS, fd, &fs) != 0 || fs.f_bsize <= 0) {
        fail("fstatfs\n", 16);
    }
    if (sys2(SYS_STATFS, dir, &fs) != 0 || fs.f_blocks <= 0) {
        fail("statfs\n", 17);
    }
    if (sys1(SYS_CLOSE, fd) != 0) {
        fail("close\n", 18);
    }

    // `faccessat`: readable, not executable.
    if (sys3(SYS_FACCESSAT, AT_FDCWD, file, R_OK) != 0) {
        fail("faccessat r\n", 19);
    }
    if (sys3(SYS_FACCESSAT, AT_FDCWD, file, X_OK) != -13) {
        fail("faccessat x\n", 20);
    }
    if (sys3(SYS_FACCESSAT, AT_FDCWD, "/no/such/file", F_OK) != -2) {
        fail("faccessat enoent\n", 21);
    }

    // `symlinkat` and `linkat`, then `renameat` one of them.
    if (sys3(SYS_SYMLINKAT, "f", AT_FDCWD, link) != 0) {
        fail("symlinkat\n", 22);
    }
    char target[64];
    i64 n = sys4(SYS_READLINKAT, AT_FDCWD, link, target, sizeof target);
    if (n != 1 || target[0] != 'f') {
        fail("symlinkat target\n", 23);
    }
    if (sys5(SYS_LINKAT, AT_FDCWD, file, AT_FDCWD, hard, 0) != 0) {
        fail("linkat\n", 24);
    }
    if (sys4(SYS_RENAMEAT, AT_FDCWD, hard, AT_FDCWD, moved) != 0) {
        fail("renameat\n", 25);
    }
    if (sys3(SYS_FACCESSAT, AT_FDCWD, hard, F_OK) != -2) {
        fail("renameat left the source\n", 26);
    }

    // `renameat2` with `RENAME_NOREPLACE` refuses an existing target.
    if (sys5(SYS_RENAMEAT2, AT_FDCWD, moved, AT_FDCWD, file, RENAME_NOREPLACE) != -EEXIST) {
        fail("renameat2 noreplace\n", 27);
    }
    if (sys5(SYS_RENAMEAT2, AT_FDCWD, moved, AT_FDCWD, hard, RENAME_NOREPLACE) != 0) {
        fail("renameat2\n", 28);
    }

    // `utimensat` with a null `times` sets both stamps to now.
    if (sys4(SYS_UTIMENSAT, AT_FDCWD, file, 0, 0) != 0) {
        fail("utimensat\n", 29);
    }

    // `umask` returns the previous mask, so setting it twice round-trips.
    u64 old = sys1(SYS_UMASK, 0022);
    if (sys1(SYS_UMASK, old) != 0022) {
        fail("umask\n", 30);
    }

    // `chdir` then `getcwd`, then back through `fchdir`.
    i64 here = sys4(SYS_OPENAT, AT_FDCWD, ".", O_RDONLY, 0);
    if (here < 0) {
        fail("openat dot\n", 31);
    }
    if (sys1(SYS_CHDIR, sub) != 0) {
        fail("chdir\n", 32);
    }
    char cwd[512];
    i64 m = sys2(SYS_GETCWD, cwd, sizeof cwd);
    if (m <= 0 || !ends_with(cwd, "/sub")) {
        fail("chdir getcwd\n", 33);
    }
    if (sys1(SYS_FCHDIR, here) != 0) {
        fail("fchdir\n", 34);
    }
    if (sys2(SYS_GETCWD, cwd, sizeof cwd) <= 0 || ends_with(cwd, "/sub")) {
        fail("fchdir getcwd\n", 35);
    }
    sys1(SYS_CLOSE, here);

    // `unlinkat`, with and without `AT_REMOVEDIR`.
    if (sys3(SYS_UNLINKAT, AT_FDCWD, link, 0) != 0) {
        fail("unlinkat link\n", 36);
    }
    if (sys3(SYS_UNLINKAT, AT_FDCWD, file, 0) != 0) {
        fail("unlinkat file\n", 37);
    }
    if (sys3(SYS_UNLINKAT, AT_FDCWD, hard, 0) != 0) {
        fail("unlinkat hard\n", 38);
    }
    if (sys3(SYS_UNLINKAT, AT_FDCWD, sub, AT_REMOVEDIR) != 0) {
        fail("unlinkat rmdir\n", 39);
    }
    if (sys3(SYS_UNLINKAT, AT_FDCWD, sub, 0) != -2) {
        fail("unlinkat gone\n", 40);
    }

    puts_raw("fsops\n");
    exit_group(0);
    return 0;
}
