// What crt1.o / Scrt1.o actually do: hand control to glibc's
// __libc_start_main, which is the function that runs the initialisers, sets up
// stdio, and finally calls main.
//
//   int __libc_start_main(int (*main)(int, char **, char **), int argc,
//                         char **argv, void (*init)(void), void (*fini)(void),
//                         void (*rtld_fini)(void), void *stack_end);
//
// aarch64 passes those in x0-x6. The loader leaves the dynamic linker's
// finaliser in x0 (that is the ELF entry convention for a dynamically linked
// executable), so it becomes rtld_fini. Since glibc 2.34 the init/fini
// arguments are unused — the initialisers come from DT_INIT_ARRAY, which cold
// already runs — so they are zero.
//
//   clang --target=aarch64-linux-gnu -O1 -fuse-ld=lld -pie -nostartfiles \
//         -o hello hello.c glibcstart_aarch64.s -L<sysroot>/lib -lc
    .globl _start
    .text
_start:
    mov  x29, #0            // terminate the frame chain
    mov  x30, #0
    mov  x5, x0             // rtld_fini
    ldr  x1, [sp]           // argc
    add  x2, sp, #8         // argv
    adrp x0, main
    add  x0, x0, :lo12:main
    mov  x3, #0             // init
    mov  x4, #0             // fini
    mov  x6, sp             // stack_end
    bl   __libc_start_main
    bl   abort              // __libc_start_main does not return
