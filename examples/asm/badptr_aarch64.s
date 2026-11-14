// getrandom() with a pointer outside every guest mapping must return -EFAULT
// instead of faulting inside the loader's signal handler. Then exit 7 so the
// test can tell we survived.
//   clang --target=aarch64-linux-gnu -c badptr_aarch64.s -o badptr_aarch64.o
    .globl _start
    .text
_start:
    mov  x0, #0x1000        // not mapped by the guest
    mov  x1, #16
    mov  x8, #278           // SYS_getrandom
    svc #0
    mov  x8, #94            // SYS_exit_group
    mov  x0, #7
    svc #0
