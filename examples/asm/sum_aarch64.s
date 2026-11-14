// Linux aarch64 guest program for the cold linker/loader.
// Computes sum(1..=100) + helper() + *ptr, prints "ok\n" via write(2),
// then exit_group(42). Assemble with:
//   clang --target=aarch64-linux-gnu -c sum_aarch64.s -o sum_aarch64.o
    .globl _start
    .text
_start:
    mov x19, #0          // sum
    mov x20, #1
1:  cmp x20, #100
    b.gt 2f
    add x19, x19, x20
    add x20, x20, #1
    b 1b
2:
    bl helper            // CALL26 relocation
    adrp x8, ptr         // ADR_PREL_PG_HI21
    add  x8, x8, :lo12:ptr  // ADD_ABS_LO12_NC
    ldr  x9, [x8]        // load through pointer: .quad ptr -> ABS64 -> RELATIVE at load time
    add  x19, x19, x9
    mov x8, #64          // SYS_write
    mov x0, #1
    adrp x1, msg
    add  x1, x1, :lo12:msg
    mov x2, #3
    svc #0               // patched to brk #0x100 by the loader
    mov x8, #94          // SYS_exit_group
    mov x0, #42
    svc #0
    .data
ptr:
    .quad value
value:
    .quad 1234
msg:
    .ascii "ok\n"
    .text
helper:
    mov x10, #100
    add x19, x19, x10
    ret
