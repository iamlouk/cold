/* The library `dlopenmain.c` loads at runtime.
 *
 * It is deliberately not trivial. A plugin with no relocations, no `svc` and no
 * initialiser would let `Runtime::load_group` skip four of its five steps and
 * still pass, so this one has each:
 *
 *   - `plug_name` is a pointer in `.data.rel.ro`, so the loader has to add the
 *     load bias to it (an `R_AARCH64_RELATIVE`).
 *   - `plug_answer` writes with `svc #0`, which the loader has to rewrite to
 *     `brk` *after* the guest has started.
 *   - `plug_init` is a `DT_INIT_ARRAY` entry, so the loader has to call it.
 *
 * Built with `-shared -nostdlib`, so the write is inline asm rather than a call
 * into a libc this library does not link against. */
static const char message[] = "plug ran\n";
static const char init_message[] = "plug init\n";

const char *plug_name = "plug";

int plug_answer(void) {
    register long x8 __asm__("x8") = 64; /* write */
    register long x0 __asm__("x0") = 1;  /* stdout */
    register long x1 __asm__("x1") = (long)message;
    register long x2 __asm__("x2") = sizeof message - 1;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return 42;
}

__attribute__((constructor)) static void plug_init(void) {
    register long x8 __asm__("x8") = 64;
    register long x0 __asm__("x0") = 1;
    register long x1 __asm__("x1") = (long)init_message;
    register long x2 __asm__("x2") = sizeof init_message - 1;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
}
