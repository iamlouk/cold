// What crt1.o / Scrt1.o actually do: hand control to glibc's
// __libc_start_main, which is the function that runs the initialisers, sets up
// stdio, and finally calls main.
//
//   int __libc_start_main(int (*main)(int, char **, char **), int argc,
//                         char **argv, void (*init)(void), void (*fini)(void),
//                         void (*rtld_fini)(void), void *stack_end);
//
// rv64 passes those in a0-a6. The loader leaves the dynamic linker's finaliser
// in a0 (that is the ELF entry convention for a dynamically linked executable),
// so it becomes rtld_fini. Since glibc 2.34 the init/fini arguments are unused
// — the initialisers come from DT_INIT_ARRAY, which cold already runs — so they
// are zero.
//
//   llvm-mc -triple=riscv64-unknown-linux-gnu -filetype=obj \
//           glibcstart_riscv64.s -o glibcstart_riscv64.o
    .globl _start
    .text
_start:
    mv   s0, zero           // terminate the frame chain
    mv   ra, zero
    mv   a5, a0             // rtld_fini
    ld   a1, 0(sp)          // argc
    addi a2, sp, 8          // argv
    lla  a0, main
    li   a3, 0              // init
    li   a4, 0              // fini
    mv   a6, sp             // stack_end
    call __libc_start_main
    call abort              // __libc_start_main does not return
