// The guest is told the host process's identity, not a made-up one.
//
// The reason is the filesystem: `ls -l` prints a file's real owner, so a guest
// that compares that against its own `getuid` must not see a mismatch that does
// not exist. The comparison below is exactly that, which is why it is worth
// more than printing the numbers and eyeballing them.
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

int main(int argc, char **argv) {
    // The loader is a process like any other, so the guest sees its pid. A
    // stand-in would make `getpid` disagree with anything the guest learns
    // about the process from outside.
    printf("realpid=%d\n", getpid() > 1);

    int fd = open(argv[1], O_RDONLY);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0) {
        printf("stat failed\n");
        return 1;
    }
    close(fd);

    // The ids are the host's, so they agree with the owner of a file the host
    // created.
    printf("owner=%d\n", st.st_uid == getuid());
    printf("group=%d\n", st.st_gid == getgid());
    return 0;
}
