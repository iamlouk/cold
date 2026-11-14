// Reads the hidden thread-local variable out of the shared library and exits
// with its value.
//
//   clang --target=aarch64-linux-gnu -O1 -fuse-ld=lld -nostdlib -pie \
//         -o tlshiddenuser tlshiddenuser.c -L. -ltlshidden
int gethidden(void);

static long syscall1(long nr, long a0) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
    return x0;
}

void _start(void) {
    syscall1(94, gethidden());
}
