// Calls the ifunc defined in ifunc.c. The call goes through the IPLT, whose GOT
// slot is filled by an R_AARCH64_IRELATIVE relocation — the one relocation kind
// cold refuses to apply, because applying it means calling the resolver.
void foo(void);

void _start(void) {
    foo();
}
