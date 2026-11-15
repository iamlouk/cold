// A guest whose *worker* creates another thread.
//
// This is the case the jump-out-and-back round trip has to get right per thread:
// `clone` leaves the trap handler through a thread-local `sigsetjmp` buffer, and
// a nested clone from a worker must not clobber the main thread's. The output
// order is deterministic — B writes before it exits, A waits for B, main waits
// for A — so a clobbered buffer shows up as a missing line or a wrong order
// rather than as a hang.
//
//   clang --target=aarch64-linux-gnu -c clonenested_aarch64.s -o clonenested_aarch64.o

    .equ STACK_SIZE, 65536
    .equ SPIN_LIMIT, 0x1000 << 16
    // CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND (0x0f00)
    // |CLONE_THREAD|CLONE_SYSVSEM|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID
    // (0x0035_0000) |CLONE_CHILD_SETTID (0x0100_0000)
    .equ THREAD_FLAGS, 0x01350f00

    .globl _start
    .text
_start:
    // Two stacks: one for A, one for B.
    mov  x0, #0
    mov  x1, #STACK_SIZE
    mov  x2, #3             // PROT_READ | PROT_WRITE
    mov  x3, #0x22          // MAP_PRIVATE | MAP_ANONYMOUS
    mov  x4, #-1
    mov  x5, #0
    mov  x8, #222           // SYS_mmap
    svc  #0
    tbnz x0, #63, mmap_failed
    add  x19, x0, #STACK_SIZE

    mov  x0, #0
    mov  x1, #STACK_SIZE
    mov  x2, #3
    mov  x3, #0x22
    mov  x4, #-1
    mov  x5, #0
    mov  x8, #222
    svc  #0
    tbnz x0, #63, mmap_failed
    add  x20, x0, #STACK_SIZE

    // clone A.
    movz x0, #THREAD_FLAGS & 0xffff
    movk x0, #THREAD_FLAGS >> 16, lsl #16
    mov  x1, x19
    adrp x2, a_tid
    add  x2, x2, :lo12:a_tid
    mov  x3, x2
    mov  x4, #0
    mov  x8, #220           // SYS_clone
    svc  #0
    cbnz x0, main_wait

// A: create B, then wait for it.
thread_a:
    movz x0, #THREAD_FLAGS & 0xffff
    movk x0, #THREAD_FLAGS >> 16, lsl #16
    mov  x1, x20
    adrp x2, b_tid
    add  x2, x2, :lo12:b_tid
    mov  x3, x2
    mov  x4, #0
    mov  x8, #220           // SYS_clone
    svc  #0
    cbnz x0, a_wait

// B: the innermost thread.
thread_b:
    mov  x0, #1
    adrp x1, b_msg
    add  x1, x1, :lo12:b_msg
    mov  x2, #2
    mov  x8, #64            // SYS_write
    svc  #0
    mov  x0, #0
    mov  x8, #93            // SYS_exit
    svc  #0

a_wait:
    adrp x0, b_tid
    add  x0, x0, :lo12:b_tid
    bl   wait_word
    cbnz x0, stuck
    mov  x0, #1
    adrp x1, a_msg
    add  x1, x1, :lo12:a_msg
    mov  x2, #2
    mov  x8, #64            // SYS_write
    svc  #0
    mov  x0, #0
    mov  x8, #93            // SYS_exit
    svc  #0

main_wait:
    adrp x0, a_tid
    add  x0, x0, :lo12:a_tid
    bl   wait_word
    cbnz x0, stuck
    mov  x0, #1
    adrp x1, m_msg
    add  x1, x1, :lo12:m_msg
    mov  x2, #2
    mov  x8, #64            // SYS_write
    svc  #0
    mov  x0, #0
    mov  x8, #94            // SYS_exit_group
    svc  #0

// x0 = a word `CLONE_CHILD_SETTID` writes and `CLONE_CHILD_CLEARTID` clears.
// Waits for it to become non-zero, then zero. Returns 0, or 1 on timeout.
wait_word:
    movz x11, #SPIN_LIMIT & 0xffff
    movk x11, #SPIN_LIMIT >> 16, lsl #16
1:  ldr  w10, [x0]
    cbnz w10, 2f
    subs x11, x11, #1
    b.ne 1b
    mov  x0, #1
    ret
2:  movz x11, #SPIN_LIMIT & 0xffff
    movk x11, #SPIN_LIMIT >> 16, lsl #16
3:  ldr  w10, [x0]
    cbz  w10, 4f
    subs x11, x11, #1
    b.ne 3b
    mov  x0, #1
    ret
4:  mov  x0, #0
    ret

// One distinct exit code per failure mode, so the test can tell them apart.
mmap_failed:
    mov  x0, #1
    b    fail
stuck:
    mov  x0, #2
fail:
    mov  x8, #94            // SYS_exit_group
    svc  #0

    .section .rodata
b_msg:
    .ascii "b\n"
a_msg:
    .ascii "a\n"
m_msg:
    .ascii "m\n"

    .bss
    .align 2
a_tid:
    .word 0
b_tid:
    .word 0
