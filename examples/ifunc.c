// An ifunc: `foo`'s address is not known until a resolver function is called.
// Kept in its own translation unit so the caller cannot devirtualise the call,
// and non-preemptible (defined in the executable) so lld emits a real
// R_AARCH64_IRELATIVE dynamic relocation instead of folding it at link time.
//
//   clang --target=aarch64-linux-gnu -O1 -fuse-ld=lld -nostdlib -pie \
//         -o ifunc ifunc.c ifuncuser.c
static void impl(void) {
    __asm__ volatile("" ::: "memory");
}

static void *resolver(void) {
    return impl;
}

void foo(void) __attribute__((ifunc("resolver")));
