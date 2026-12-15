// `TCSETS`/`TCSETSW`/`TCSETSF` (and the `*2` spellings): cold translates the guest's
// kernel-layout `struct termios` into Darwin's and applies it with the matching
// `TIOCSETA*`. On a real terminal (this test runs under `script`'s pty) the write
// succeeds and a following `TCGETS` shows the change; on a regular file the host
// itself refuses with ENOTTY, which is passed through.
//
// The kernel's 36-byte `struct termios` and the asm-generic request numbers are
// spelled out: the sysroot has no <asm/ioctls.h>.
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

#define TCGETS 0x5401
#define TCSETS 0x5402
#define TCSETSW 0x5403
#define TCSETSF 0x5404
#define TCGETS2 0x802C542A
#define TCSETS2 0x402C542B
#define ENOTTY 25

// The kernel's `struct termios` (asm-generic, NCCS=19): 36 bytes.
struct ktermios {
    unsigned int c_iflag, c_oflag, c_cflag, c_lflag;
    unsigned char c_line;
    unsigned char c_cc[19];
};
// `struct termios2` (TCGETS2/TCSETS2): the 36 bytes plus two speed fields.
struct ktermios2 {
    struct ktermios t;
    unsigned int c_ispeed, c_ospeed;
};

#define ECHO 0x8
#define ICANON 0x2

extern int ioctl(int fd, unsigned long request, ...);
extern int *__errno_location(void);

int main(int argc, char **argv) {
    // On a regular file the terminal requests are ENOTTY, passed through.
    int fd = open(argv[1], O_RDONLY);
    struct ktermios t;
    *__errno_location() = 0;
    int r = ioctl(fd, TCGETS, &t);
    printf("file_tcgets=%d enotty=%d\n", r, *__errno_location() == ENOTTY);
    *__errno_location() = 0;
    r = ioctl(fd, TCSETS, &t);
    printf("file_tcsets=%d enotty=%d\n", r, *__errno_location() == ENOTTY);
    close(fd);

    // On the pty (fd 1 under `script`), TCGETS succeeds; clear ICANON and ECHO with
    // TCSETS, and TCGETS must show both gone. The *W/*F spellings take the same
    // struct and must also succeed.
    if (!isatty(1)) {
        printf("not a tty\n");
        return 0;
    }
    r = ioctl(1, TCGETS, &t);
    printf("pty_tcgets=%d\n", r == 0);
    unsigned int before = t.c_lflag;
    t.c_lflag &= ~(unsigned int)(ICANON | ECHO);
    r = ioctl(1, TCSETS, &t);
    printf("pty_tcsets=%d\n", r == 0);
    struct ktermios t2;
    r = ioctl(1, TCGETS, &t2);
    int cleared = r == 0 && (t2.c_lflag & (ICANON | ECHO)) == 0 &&
                  (before & (ICANON | ECHO)) != 0;
    printf("pty_echo_iconon_cleared=%d\n", cleared ? 1 : 0);

    // TCSETSW/TCSETSF take the same struct.
    printf("pty_tcsetsw=%d\n", ioctl(1, TCSETSW, &t2) == 0);
    printf("pty_tcsetsf=%d\n", ioctl(1, TCSETSF, &t2) == 0);

    // The `*2` spellings carry the two explicit speeds.
    struct ktermios2 t2s;
    r = ioctl(1, TCGETS2, &t2s);
    printf("pty_tcgets2=%d\n", r == 0);
    t2s.t.c_lflag = t2.c_lflag;
    printf("pty_tcsets2=%d\n", ioctl(1, TCSETS2, &t2s) == 0);
    return 0;
}
