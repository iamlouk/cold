// Guest that reads argc/argv from the initial stack: prints argv[1] if
// present, then exit_group(argc).
    .globl _start
    .text
_start:
    ldr x19, [sp]          // argc
    cmp x19, #2
    b.lt 1f
    ldr x20, [sp, #16]     // argv[1]
    mov x21, #0            // strlen
2:  ldrb w22, [x20, x21]
    cbz w22, 3f
    add x21, x21, #1
    b 2b
3:  mov x8, #64            // SYS_write
    mov x0, #1
    mov x1, x20
    mov x2, x21
    svc #0
1:  mov x8, #94            // SYS_exit_group(argc)
    mov x0, x19
    svc #0
