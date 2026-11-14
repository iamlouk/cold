// getrandom() with a pointer outside every guest mapping must return -EFAULT
// instead of faulting inside the loader's signal handler. The guest then exits 7
// if the errno is exactly -EFAULT and 8 if it is anything else, so the test pins
// the errno rather than only "did not crash".
//   clang --target=aarch64-linux-gnu -c badptr_aarch64.s -o badptr_aarch64.o
    .globl _start
    .text
_start:
    mov  x0, #0x1000        // not mapped by the guest
    mov  x1, #16
    mov  x8, #278           // SYS_getrandom
    svc #0
    cmn  x0, #14            // x0 + 14 == 0, i.e. x0 == -EFAULT
    mov  x0, #8             // some other errno, or a positive return
    b.ne 1f
    mov  x0, #7             // -EFAULT, as expected
1:
    mov  x8, #94            // SYS_exit_group
    svc #0
