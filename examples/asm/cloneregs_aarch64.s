// A `clone` child inherits the parent's register file.
//
// Linux copies the parent's registers into the child, with x0 zeroed and sp
// replaced by the stack the parent asked for. glibc's `clone` wrapper depends on
// it: it passes the thread's start routine in x0 and its argument in x1 across
// the `svc` and reads them back in the child. cold's entry stub traps so the trap
// handler can install the whole file, which is what this checks — every general
// register, plus sp and x0.
//
//   clang --target=aarch64-linux-gnu -c cloneregs_aarch64.s -o cloneregs_aarch64.o

    .equ CLONE_FLAGS, 0x00350f00   // VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|SETTLS|PARENT_SETTID|CHILD_CLEARTID
    .equ STACK_SIZE, 0x10000
    .equ PROT_READ_WRITE, 3
    .equ MAP_PRIVATE_ANON, 0x22
    .equ SPIN_LIMIT, 0x1000 << 16

// One bit per register, so a failure names which one without a second run.
.macro CHECK reg, val, bit
    movz x10, #\val
    cmp  \reg, x10
    b.eq 9f
    orr  x9, x9, #\bit
9:
.endm

    .globl _start
    .text
_start:
    mov  x0, #0
    mov  x1, #STACK_SIZE
    mov  x2, #PROT_READ_WRITE
    mov  x3, #MAP_PRIVATE_ANON
    mov  x4, #-1
    mov  x5, #0
    mov  x8, #222           // SYS_mmap
    svc  #0
    tbnz x0, #63, mmap_failed
    adrp x9, stack_base
    add  x9, x9, :lo12:stack_base
    str  x0, [x9]
    add  x1, x0, #STACK_SIZE

    // The values the child has to find. x0 is the clone flags, so it is not one
    // of them; the child must see 0 there instead.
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
    movz x29, #0xbbbb
    movz x30, #0xcccc

    movz x0, #CLONE_FLAGS & 0xffff
    movk x0, #CLONE_FLAGS >> 16, lsl #16
    mov  x2, #0
    mov  x3, #0             // tls: aarch64 puts it before child_tid
    adrp x4, child_word
    add  x4, x4, :lo12:child_word
    mov  x8, #220           // SYS_clone
    svc  #0
    tbnz x0, #63, clone_failed
    cbz  x0, child

    // Wait for the child to report, then for its exit to clear the word.
    adrp x9, done
    add  x9, x9, :lo12:done
    movz x11, #SPIN_LIMIT & 0xffff
    movk x11, #SPIN_LIMIT >> 16, lsl #16
1:  ldr  w10, [x9]
    cbnz w10, 2f
    subs x11, x11, #1
    b.eq child_never_ran
    b    1b
2:  adrp x9, child_word
    add  x9, x9, :lo12:child_word
    movz x11, #SPIN_LIMIT & 0xffff
    movk x11, #SPIN_LIMIT >> 16, lsl #16
3:  ldr  w10, [x9]
    cbz  w10, 4f
    subs x11, x11, #1
    b.eq child_never_exited
    b    3b

    // The child's verdict: 0 means every register matched.
4:  adrp x9, bad
    add  x9, x9, :lo12:bad
    ldr  w10, [x9]
    cbnz w10, registers_wrong

    mov  x0, #1
    adrp x1, ok_msg
    add  x1, x1, :lo12:ok_msg
    mov  x2, #5
    mov  x8, #64            // SYS_write
    svc  #0
    cmp  x0, #5
    b.ne write_failed
    mov  x0, #0
    mov  x8, #94            // SYS_exit_group
    svc  #0

child:
    mov  x9, #0
    // x0 is what `clone` returns in the child, and glibc's wrapper branches on it.
    cbnz x0, 1f
    b    2f
1:  orr  x9, x9, #1
2:  CHECK x19, 0x1111, 2
    CHECK x20, 0x2222, 4
    CHECK x21, 0x3333, 8
    CHECK x22, 0x4444, 16
    CHECK x23, 0x5555, 32
    CHECK x24, 0x6666, 64
    CHECK x25, 0x7777, 128
    CHECK x26, 0x8888, 256
    CHECK x27, 0x9999, 512
    CHECK x28, 0xaaaa, 1024
    CHECK x29, 0xbbbb, 2048
    CHECK x30, 0xcccc, 4096

    // sp is the one register that is *not* inherited: it is the stack the parent
    // asked for, and it must be its top.
    adrp x10, stack_base
    add  x10, x10, :lo12:stack_base
    ldr  x10, [x10]
    add  x10, x10, #STACK_SIZE
    cmp  sp, x10
    b.eq 3f
    orr  x9, x9, #8192
3:
    adrp x10, bad
    add  x10, x10, :lo12:bad
    str  w9, [x10]
    adrp x10, done
    add  x10, x10, :lo12:done
    mov  w11, #1
    str  w11, [x10]
    mov  x0, #0
    mov  x8, #93            // SYS_exit
    svc  #0

// One distinct exit code per failure mode.
mmap_failed:
    mov  x0, #1
    b    fail
clone_failed:
    mov  x0, #2
    b    fail
child_never_ran:
    mov  x0, #3
    b    fail
child_never_exited:
    mov  x0, #4
    b    fail
registers_wrong:
    mov  x0, #5
    b    fail
write_failed:
    mov  x0, #6
fail:
    mov  x8, #94            // SYS_exit_group
    svc  #0

    .section .rodata
ok_msg:
    .ascii "regs\n"

    .data
    .align 3
stack_base:
    .quad 0
    .align 2
child_word:
    .word 0
done:
    .word 0
bad:
    .word 0
