// The strong definition of `answer` (see weak_aarch64.s).
//   clang --target=aarch64-linux-gnu -c weaklib_aarch64.s -o weaklib_aarch64.o
    .globl answer
    .text
answer:
    mov  x0, #2             // strong definition: exit 2
    ret
