// A guest that maps its own memory: mmap, write, mprotect to read-only, replace
// the mapping with MAP_FIXED, munmap. The loader has to honour the protection
// bits and the address hint, not just hand out anonymous RW pages.
//
// With an argument it also maps that file read-only and prints its contents,
// which is the file-backed path: cold maps anonymous memory and fills it from
// the descriptor, because a flat address space has no way to map a file.
//
//   S=examples/sysroot
//   clang --target=aarch64-linux-gnu -O1 -fuse-ld=lld -pie -nostartfiles \
//         -nodefaultlibs -isystem $S/usr/include \
//         -isystem $S/usr/include/aarch64-linux-gnu \
//         -o guestmmap guestmmap.c examples/asm/glibcstart_aarch64.s -L$S/lib -lc
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

int main(int argc, char **argv) {
    size_t len = 4096;
    char *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        printf("mmap failed\n");
        return 1;
    }
    strcpy(p, "written by the guest");
    printf("mapped=%s\n", p);

    // Read-only from here on. The guest does not write again, so this only has
    // to succeed and leave the contents alone.
    if (mprotect(p, len, PROT_READ) != 0) {
        printf("mprotect failed\n");
        return 1;
    }
    printf("readonly=%s\n", p);

    // MAP_FIXED over a mapping the guest already has: the loader has to honour
    // the address rather than letting the kernel choose, and the old contents
    // must be gone. Darwin refuses MAP_FIXED at an address nothing is mapped
    // at, so replacing an existing mapping is the only form of it that can be
    // tested here.
    char *again = mmap(p, len, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    printf("fixed=%d\n", again == p);
    printf("fixed_zeroed=%d\n", again[0] == 0);

    if (munmap(again, len) != 0) {
        printf("munmap failed\n");
        return 1;
    }
    printf("unmapped\n");
    // The range is gone, so protecting it fails: this is how the guest can tell
    // that `munmap` and `mprotect` reach the host instead of being no-ops.
    printf("protect_after_unmap=%d\n", mprotect(again, len, PROT_READ) != 0);

    // `munmap` rounds its length up to whole guest pages, as Linux does, so this
    // takes the whole first guest page and the second byte with it. The second
    // guest page shares the 16 KiB host page on this host and must stay mapped —
    // only host pages the request fully covers are taken back.
    char *page = mmap(NULL, 2 * len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        printf("page mmap failed\n");
        return 1;
    }
    page[1] = 'x';
    page[len] = 'y';
    if (munmap(page, 1) != 0) {
        printf("short munmap failed\n");
        return 1;
    }
    printf("munmap_rounded=%d\n", write(1, page + 1, 1) == -1);
    // Read, not write: a raw `write(1, ...)` interleaves with the buffered
    // printf output above. Reading the neighbour faults (SIGBUS) if the whole
    // host page was taken back.
    printf("munmap_neighbour=%d\n", page[len] == 'y');

    if (argc < 2) {
        return 0;
    }
    int fd = open(argv[1], O_RDONLY);
    if (fd < 0) {
        printf("open failed\n");
        return 1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        printf("fstat failed\n");
        return 1;
    }
    size_t size = (size_t)st.st_size;
    char *file = mmap(NULL, size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (file == MAP_FAILED) {
        printf("file mmap failed\n");
        return 1;
    }
    printf("file=%.*s\n", (int)size, file);
    // The mapping did not move the descriptor's offset.
    printf("offset=%lld\n", (long long)lseek(fd, 0, SEEK_CUR));
    munmap(file, size);
    close(fd);

    // MAP_SHARED is the write-through path: a write through the mapping has to
    // reach the file, so a fresh read sees it. cold maps the file itself on the
    // native backend, and maps the host file's pages into the VM on hvf.
    int wfd = open(argv[1], O_RDWR);
    if (wfd < 0) {
        printf("shared open failed\n");
        return 1;
    }
    char *shared = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, wfd, 0);
    if (shared == MAP_FAILED) {
        printf("shared mmap failed\n");
        return 1;
    }
    memcpy(shared, "SHARED!", 8);
    munmap(shared, size);
    char buf[16] = {0};
    ssize_t n = pread(wfd, buf, 8, 0);
    printf("shared_wrote=%d shared_read=%.*s\n", n == 8, n > 0 ? n : 0, buf);
    close(wfd);
    return 0;
}
