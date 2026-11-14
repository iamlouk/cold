// Calls the ifunc defined in tlsifunc.c. The call goes through the IPLT, whose
// GOT slot is filled by an R_AARCH64_IRELATIVE relocation.
void foo(void);

void _start(void) {
    foo();
    register long x8 __asm__("x8") = 94; // exit_group
    register long x0 __asm__("x0") = 0;
    __asm__ volatile("svc #0" : : "r"(x8), "r"(x0) : "memory");
    __builtin_unreachable();
}
