// Guest issuing an unsupported syscall number.
    .globl _start
    .text
_start:
    mov x8, #9999
    svc #0
