// The top of the chain. Exits with foo(), which is bar() + 22 = 42, so the exit
// code proves both libraries were loaded and both relocations applied.
//
//   clang --target=aarch64-linux-gnu -O1 -fuse-ld=lld -nostdlib -pie \
//         -o chainmain chainmain.c -L. -lfoo
int foo(void);

void _start(void) {
    register long x8 __asm__("x8") = 94; // exit_group
    register long x0 __asm__("x0") = foo();
    __asm__ volatile("svc #0" : : "r"(x8), "r"(x0) : "memory");
    __builtin_unreachable();
}
