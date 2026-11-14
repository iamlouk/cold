// An ifunc whose resolver returns 0.
//
// A resolver's return value *is* the function's address, so 0 means the guest
// asked for a function at address zero. Storing that would leave a null pointer
// in the IPLT slot and turn the first call into a jump to 0 — a crash far from
// the cause. cold refuses instead, naming the resolver.
//
//   clang --target=aarch64-linux-gnu -O1 -fuse-ld=lld -nostdlib -pie \
//         -o ifuncnull ifuncnull.c ifuncuser.c
static void *resolver(void) {
    return 0;
}

void foo(void) __attribute__((ifunc("resolver")));
