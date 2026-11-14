// An ifunc whose resolver reads the shared library's thread-local variable.
//
// The resolver is guest code that cold calls after relocation, so this only
// works if the TLS block was placed before the resolvers ran. That ordering is
// the point of the test: a loader that resolves ifuncs first would have the
// resolver read whatever the TPREL relocation had not yet written.
//
// Kept in its own translation unit so the caller cannot devirtualise the call,
// and non-preemptible (defined in the executable) so lld emits a real
// R_AARCH64_IRELATIVE dynamic relocation instead of folding it at link time.
//
//   clang --target=aarch64-linux-gnu -O1 -fuse-ld=lld -nostdlib -pie \
//         -o tlsifunc tlsifunc.c tlsifuncuser.c -L. -ltlsifunc
int *getshared(void);

static long sys_write(int fd, const void *buf, unsigned long n) {
    register long x8 __asm__("x8") = 64;
    register long x0 __asm__("x0") = fd;
    register long x1 __asm__("x1") = (long)buf;
    register long x2 __asm__("x2") = n;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
}

static void sys_exit(int code) {
    register long x8 __asm__("x8") = 94;
    register long x0 __asm__("x0") = code;
    __asm__ volatile("svc #0" : : "r"(x8), "r"(x0) : "memory");
    __builtin_unreachable();
}

static void good(void) {
    sys_write(1, "tlsifunc\n", 9);
}

// Reached only if the resolver saw the wrong value, so the test can tell "the
// TLS block was not placed yet" from "the ifunc was never called".
static void bad(void) {
    sys_write(1, "tls not placed before the resolver\n", 34);
    sys_exit(1);
}

static void *resolver(void) {
    return *getshared() == 7 ? (void *)good : (void *)bad;
}

void foo(void) __attribute__((ifunc("resolver")));
