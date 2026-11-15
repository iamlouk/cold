// A syscall preserves the guest's register file, FP registers included.
//
// Every `svc` is rewritten to a `brk`, and the trap handler now hands the call
// to a trampoline that runs in ordinary context: it copies the interrupted
// register file out, runs Rust code that clobbers every caller-saved register
// and the whole NEON file, then copies the file back. If that copy is wrong in
// either direction the guest sees corrupted state, which is what this checks.
//
//   clang --target=aarch64-linux-gnu -c tramprefs_aarch64.s -o tramprefs_aarch64.o

    .equ SYS_GETPID, 172
    .equ SYS_WRITE, 64
    .equ SYS_EXIT_GROUP, 94

// One bit per register, so a failure names which one without a second run.
.macro CHECK reg, val, bit
    movz x11, #\val
    cmp  \reg, x11
    b.eq 9f
    orr  x9, x9, #\bit
9:
.endm

// The FP half: compare the register's bit pattern against the table entry.
.macro CHECKFP reg, off, bit
    ldr  x11, [x10, #\off]
    fmov x12, \reg
    cmp  x12, x11
    b.eq 9f
    orr  x9, x9, #\bit
9:
.endm

    .globl _start
    .text
_start:
    // The values that have to survive. d0-d7 come from the table so the
    // expected bit patterns are not held in a register the check could clobber.
    adrp x10, fp_vals
    add  x10, x10, :lo12:fp_vals
    ldp  d0, d1, [x10]
    ldp  d2, d3, [x10, #16]
    ldp  d4, d5, [x10, #32]
    ldp  d6, d7, [x10, #48]

    movz x19, #0x1111
    movz x20, #0x2222
    movz x21, #0x3333
    movz x22, #0x4444
    movz x23, #0x5555
    movz x24, #0x6666
    movz x25, #0x7777
    movz x26, #0x8888
    movz x27, #0x9999
    movz x28, #0xaaaa

    mov  x9, #0

    // A syscall that returns a value.
    mov  x8, #SYS_GETPID
    svc  #0
    tbnz x0, #63, syscall_failed
    bl   check

    // A syscall that blocks: a different arm of the trampoline.
    mov  x0, #1
    adrp x1, ok_msg
    add  x1, x1, :lo12:ok_msg
    mov  x2, #3
    mov  x8, #SYS_WRITE
    svc  #0
    cmp  x0, #3
    b.ne write_failed
    bl   check

    cbnz x9, registers_wrong

    mov  x0, #0
    mov  x8, #SYS_EXIT_GROUP
    svc  #0

// Compare the whole file against what `_start` set. Accumulates into x9.
check:
    CHECK   x19, 0x1111, 1
    CHECK   x20, 0x2222, 2
    CHECK   x21, 0x3333, 4
    CHECK   x22, 0x4444, 8
    CHECK   x23, 0x5555, 16
    CHECK   x24, 0x6666, 32
    CHECK   x25, 0x7777, 64
    CHECK   x26, 0x8888, 128
    CHECK   x27, 0x9999, 256
    CHECK   x28, 0xaaaa, 512
    adrp x10, fp_vals
    add  x10, x10, :lo12:fp_vals
    CHECKFP d0, 0,  1024
    CHECKFP d1, 8,  2048
    CHECKFP d2, 16, 4096
    CHECKFP d3, 24, 8192
    CHECKFP d4, 32, 16384
    CHECKFP d5, 40, 32768
    CHECKFP d6, 48, 65536
    CHECKFP d7, 56, 131072
    ret

syscall_failed:
    adrp x1, syscall_msg
    add  x1, x1, :lo12:syscall_msg
    mov  x2, #15
    b    fail
write_failed:
    adrp x1, write_msg
    add  x1, x1, :lo12:write_msg
    mov  x2, #13
    b    fail
registers_wrong:
    adrp x1, regs_msg
    add  x1, x1, :lo12:regs_msg
    mov  x2, #16
fail:
    mov  x0, #1
    mov  x8, #SYS_WRITE
    svc  #0
    mov  x0, #1
    mov  x8, #SYS_EXIT_GROUP
    svc  #0

    .section .rodata
    .balign 8
fp_vals:
    .double 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0
ok_msg:
    .ascii "ok\n"
syscall_msg:
    .ascii "syscall failed\n"
write_msg:
    .ascii "write failed\n"
regs_msg:
    .ascii "registers wrong\n"
