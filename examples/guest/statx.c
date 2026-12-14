// `statx`, `newfstatat` with `AT_NO_AUTOMOUNT`, and the read-only `TCGETS` —
// the three syscall gaps that kept glibc's `ls` from finishing.
//
//   make -C tests build/statx.elf
//   build/statx.elf <file> <symlink-to-file>
#include "guest.h"

#define O_RDONLY 0

int guest_main(u64 *stack) {
    u64 argc = stack[0];
    char **argv = (char **)(stack + 1);
    if (argc < 3) {
        fail("usage: statx <file> <symlink>\n", 1);
    }
    const char *file = argv[1];
    const char *link = argv[2];

    // `statx` fills the 256-byte struct: the basic stats come back in the
    // mask, the mode says regular file, the size is the file's.
    struct linux_statx sx;
    if (sys5(SYS_STATX, AT_FDCWD, file, 0, STATX_BASIC_STATS, &sx) != 0) {
        fail("statx\n", 2);
    }
    if ((sx.stx_mask & STATX_BASIC_STATS) != STATX_BASIC_STATS ||
        (sx.stx_mode & S_IFMT) != S_IFREG || sx.stx_size != 5) {
        fail("statx fields\n", 3);
    }

    // `AT_NO_AUTOMOUNT` is a no-op on macOS, so it is accepted, not EINVAL.
    if (sys5(SYS_STATX, AT_FDCWD, file, AT_NO_AUTOMOUNT, STATX_BASIC_STATS, &sx) != 0) {
        fail("statx no_automount\n", 4);
    }

    // `newfstatat` with `AT_NO_AUTOMOUNT` — the call ls's fallback makes — and
    // the two syscalls agree on the inode and size.
    struct linux_stat st;
    if (sys4(SYS_NEWFSTATAT, AT_FDCWD, file, &st, AT_NO_AUTOMOUNT) != 0) {
        fail("fstatat no_automount\n", 5);
    }
    if (st.st_ino != sx.stx_ino || st.st_size != sx.stx_size) {
        fail("fstatat agrees with statx\n", 6);
    }

    // `AT_SYMLINK_NOFOLLOW` reports the link itself, through either syscall.
    if (sys5(SYS_STATX, AT_FDCWD, link, AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS, &sx) != 0 ||
        (sx.stx_mode & S_IFMT) != S_IFLNK) {
        fail("statx lstat\n", 7);
    }
    if (sys4(SYS_NEWFSTATAT, AT_FDCWD, link, &st, AT_SYMLINK_NOFOLLOW) != 0 ||
        (st.st_mode & S_IFMT) != S_IFLNK) {
        fail("fstatat lstat\n", 8);
    }

    // `TCGETS` is forwarded to the host: on a regular file the host itself
    // refuses with ENOTTY, which is what the guest sees. `TCSETS` stays
    // refused by cold with the same errno — read-only is the whole scope.
    i64 fd = sys4(SYS_OPENAT, AT_FDCWD, file, O_RDONLY, 0);
    if (fd < 0) {
        fail("openat\n", 9);
    }
    struct linux_termios tio;
    if (sys3(SYS_IOCTL, fd, TCGETS, &tio) != -ENOTTY) {
        fail("tcgets on a file is ENOTTY\n", 10);
    }
    if (sys3(SYS_IOCTL, fd, TCGETS2, &tio) != -ENOTTY) {
        fail("tcgets2 on a file is ENOTTY\n", 11);
    }
    if (sys3(SYS_IOCTL, fd, TCSETS, &tio) != -ENOTTY) {
        fail("tcsets stays refused\n", 12);
    }

    // On a terminal — the second RUN line runs this under `script` — TCGETS
    // succeeds and the translated flags read back in Linux's layout. CS8,
    // ISIG and ONLCR sit at different bit positions on Darwin, so a
    // pass-through would clear all three.
    if (sys3(SYS_IOCTL, 1, TCGETS, &tio) == 0) {
        if ((tio.c_cflag & LINUX_CS8) != LINUX_CS8 ||
            (tio.c_lflag & LINUX_ISIG) != LINUX_ISIG ||
            (tio.c_oflag & LINUX_ONLCR) != LINUX_ONLCR) {
            fail("tcgets translation\n", 13);
        }
        puts_raw("tty=1\n");
    } else {
        puts_raw("tty=0\n");
    }

    puts_raw("statx\n");
    exit_group(0);
    return 0;
}
