// Many relative relocations, so lld packs them into DT_RELR instead of spending
// 24 bytes on an Elf64_Rela for each. Every pointer here is an
// R_AARCH64_RELATIVE: the value is a link-time address and the loader adds the
// bias.
//
// 70 adjacent pointers, which is more than one bitmap word can describe (63),
// so the table is an address word followed by *two* bitmaps. That is the case
// that catches a decoder which forgets to advance past a full bitmap.
//
//   clang --target=aarch64-linux-gnu -O1 -ffreestanding -fno-builtin \
//         -fuse-ld=lld -nostdlib -pie -Wl,--pack-dyn-relocs=relr -o relr relr.c
#define A "alpha"
#define B "bravo"
#define C "charlie"
#define D "delta"
#define ROW A, B, C, D

static const char *const names[] = {
    ROW, ROW, ROW, ROW, ROW, ROW, ROW, ROW, ROW, ROW, ROW, ROW, ROW, ROW, ROW,
    ROW, ROW, "yankee", "zulu",
};

static long sys_write(int fd, const void *buf, unsigned long n) {
    register long x8 __asm__("x8") = 64;
    register long x0 __asm__("x0") = fd;
    register long x1 __asm__("x1") = (long)buf;
    register long x2 __asm__("x2") = n;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
}

static unsigned long strlen_(const char *s) {
    unsigned long n = 0;
    while (s[n]) {
        n++;
    }
    return n;
}

static void puts_(const char *s) {
    sys_write(1, s, strlen_(s));
    sys_write(1, "\n", 1);
}

void _start(void) {
    // Every pointer, so a relocation that was not applied reads garbage or
    // faults instead of passing silently. The first line proves the address
    // word was applied, the last proves the second bitmap was.
    for (unsigned long i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        puts_(names[i]);
    }
    register long x8 __asm__("x8") = 94; // exit_group
    register long x0 __asm__("x0") = 0;
    __asm__ volatile("svc #0" : : "r"(x8), "r"(x0) : "memory");
    __builtin_unreachable();
}
