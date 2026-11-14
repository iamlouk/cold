    .globl _start
    .text
_start:
    bl answer            // undefined here -> resolved across objects (R_AARCH64_CALL26)
    mov x8, #94          // SYS_exit_group
    svc #0               // x0 already = 42
