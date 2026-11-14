// References the same name at both versions, so the exit code says which one
// each reference got: foo@V1() * 10 + foo@@V2() * 100 + bar().
//
//   1 * 10 + 2 * 100 + 7 = 217 when versions are honoured
//   1 * 10 + 1 * 100 + 7 = 117 when the loader matches on name alone and both
//                          references collapse onto whichever entry comes first
//
//   clang --target=aarch64-linux-gnu -O1 -fuse-ld=lld -nostdlib -pie \
//         -o vermain vermain.c -L. -lver
int bar(void);
int foo(void);
__asm__(".symver foo_v1,foo@V1");
int foo_v1(void);

void _start(void) {
    register long x8 __asm__("x8") = 94; // exit_group
    register long x0 __asm__("x0") = foo_v1() * 10 + foo() * 100 + bar();
    __asm__ volatile("svc #0" : : "r"(x8), "r"(x0) : "memory");
    __builtin_unreachable();
}
