// An ifunc: `foo`'s address is not known until a resolver function is called.
// Kept in its own translation unit so the caller cannot devirtualise the call,
// and non-preemptible (defined in the executable) so lld emits a real
// R_AARCH64_IRELATIVE dynamic relocation instead of folding it at link time.
//
//   clang --target=aarch64-linux-gnu -O1 -fuse-ld=lld -nostdlib -pie \
//         -o ifunc ifunc.c ifuncuser.c
static long sys_write(int fd, const void *buf, unsigned long n) {
    register long x8 __asm__("x8") = 64;
    register long x0 __asm__("x0") = fd;
    register long x1 __asm__("x1") = (long)buf;
    register long x2 __asm__("x2") = n;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
}

// The implementation the resolver picks. It writes, so the test can tell the
// difference between "the resolver was called" and "the call reached the
// resolved address".
static void impl(void) {
    sys_write(1, "ifunc\n", 6);
}

static void *resolver(void) {
    return impl;
}

void foo(void) __attribute__((ifunc("resolver")));
