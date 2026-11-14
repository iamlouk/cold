// The guest's ioctl: the requests whose argument means the same thing on both
// systems are forwarded to the host, and the rest are refused with ENOTTY.
//
// Two headers are missing from the sysroot, so both are spelled out here:
// <asm/ioctls.h> (the request numbers, which are asm-generic's literals and so
// identical on aarch64 and riscv64) and <errno.h> (which includes
// <linux/errno.h>). glibc's own `__errno_location` is what <errno.h> expands
// `errno` to, so using it directly is the same thing without the header.
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

#define FIONBIO 0x5421
#define FIOCLEX 0x5451
#define FIONCLEX 0x5450
#define FIONREAD 0x541B
#define TIOCGWINSZ 0x5413
#define ENOTTY 25

extern int ioctl(int fd, unsigned long request, ...);
extern int *__errno_location(void);

int main(int argc, char **argv) {
    int fd = open(argv[1], O_RDONLY);
    if (fd < 0) {
        printf("open failed\n");
        return 1;
    }

    // A request cold forwards: the host sets O_NONBLOCK on the descriptor.
    int one = 1;
    printf("fionbio=%d\n", ioctl(fd, FIONBIO, &one));

    // FIOCLEX and FIONCLEX take no argument at all, so cold must pass null
    // rather than a guest address the host would dereference.
    printf("fioclex=%d\n", ioctl(fd, FIOCLEX));
    printf("fionclex=%d\n", ioctl(fd, FIONCLEX));

    // FIONREAD writes an int back through the guest's pointer, so the value has
    // to cross Mem instead of being written by the host.
    int avail = -1;
    int r = ioctl(fd, FIONREAD, &avail);
    printf("fionread=%d avail=%d\n", r, avail > 0);

    // A request cold does not implement is ENOTTY, which is what Linux returns
    // for a request the device does not support.
    *__errno_location() = 0;
    printf("unknown=%d enotty=%d\n", ioctl(fd, 0xdead, 0),
           *__errno_location() == ENOTTY);

    // A terminal request on a regular file: the host refuses it, and cold
    // passes that refusal through rather than inventing one.
    unsigned short ws[4] = {0, 0, 0, 0};
    *__errno_location() = 0;
    printf("winsize=%d enotty=%d\n", ioctl(fd, TIOCGWINSZ, ws),
           *__errno_location() == ENOTTY);

    close(fd);
    return 0;
}
