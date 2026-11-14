// A weak definition of `answer` here, a strong one in weaklib_aarch64.s: the
// strong one must win regardless of link order.
//   clang --target=aarch64-linux-gnu -c weak_aarch64.s -o weak_aarch64.o
    .globl _start
    .weak answer
    .text
_start:
    bl answer
    mov  x8, #94            // SYS_exit_group
    svc #0
answer:
    mov  x0, #1             // weak definition: exit 1
    ret
