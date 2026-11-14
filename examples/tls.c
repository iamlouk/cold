// A guest with thread-local storage. The loader has to map the PT_TLS segment,
// copy its initialisation image, zero the rest, and point TPIDR_EL0 at it so
// that the TP-relative offsets the linker baked into these instructions land on
// the right bytes.
//
//   clang --target=aarch64-linux-gnu -O1 -ftls-model=local-exec \
//         -fuse-ld=lld -nostdlib -pie -o tls tls.c
//
// `tvar` lives in .tdata (initialised, so it must be copied out of the file);
// `tzero` lives in .tbss (zero, so it must be zeroed). Printing both as digits
// distinguishes the two failures: a wrong first digit means .tdata was not
// copied, a wrong second digit means .tbss was not zeroed.
__thread int tvar = 5;
__thread int tzero;

static long syscall3(long nr, long a0, long a1, long a2) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
}

void _start(void) {
    char out[3] = {'0' + tvar, '0' + tzero, '\n'};
    syscall3(64, 1, (long)out, 3);
    syscall3(94, 0, 0, 0);
}
