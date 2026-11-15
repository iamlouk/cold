// `set_tid_address`, and what it does to `CLONE_CHILD_CLEARTID`.
//
// Linux has one word per thread that the kernel zeroes on exit, and
// `set_tid_address` is how a thread points it somewhere else. `clone` with
// `CLONE_CHILD_CLEARTID` sets the same word, so a thread that calls
// `set_tid_address` afterwards *replaces* the address `clone` installed — the
// original word is then never cleared. That override is the interesting part
// here, and it is what a `pthread_join` implementation depends on.
//
// The words start out holding sentinels rather than zero, so "still there" and
// "cleared" are distinguishable without racing the worker's exit. `clone` is
// asked for `CLONE_CHILD_CLEARTID` but *not* `CLONE_CHILD_SETTID`, so the word it
// names is only ever touched by the clear.
//
//   clang --target=aarch64-linux-gnu -c settid_aarch64.s -o settid_aarch64.o

    .equ CLONE_FLAGS, 0x00350f00   // VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|SETTLS|PARENT_SETTID|CHILD_CLEARTID
    .equ STACK_SIZE, 0x10000
    .equ PROT_READ_WRITE, 3
    .equ MAP_PRIVATE_ANON, 0x22
    .equ SPIN_LIMIT, 0x1000 << 16

    .globl _start
    .text
_start:
    mov  x8, #172           // SYS_getpid
    svc  #0
    mov  x19, x0

    adrp x22, main_word
    add  x22, x22, :lo12:main_word
    adrp x20, clone_word
    add  x20, x20, :lo12:clone_word
    adrp x21, worker_word
    add  x21, x21, :lo12:worker_word
    adrp x24, started
    add  x24, x24, :lo12:started

    // 1. The main thread's tid is the process id, and its word is left alone
    //    because the main thread has not exited.
    mov  x0, x22
    mov  x8, #96            // SYS_set_tid_address
    svc  #0
    cmp  x0, x19
    b.ne main_tid_wrong
    ldr  w9, [x22]
    cmp  w9, #0x123
    b.ne main_word_touched

    // 2. A stack for the worker.
    mov  x0, #0
    mov  x1, #STACK_SIZE
    mov  x2, #PROT_READ_WRITE
    mov  x3, #MAP_PRIVATE_ANON
    mov  x4, #-1
    mov  x5, #0
    mov  x8, #222           // SYS_mmap
    svc  #0
    tbnz x0, #63, mmap_failed
    add  x1, x0, #STACK_SIZE

    // 3. clone(flags, stack, NULL, &clone_word, 0)
    movz x0, #CLONE_FLAGS & 0xffff
    movk x0, #CLONE_FLAGS >> 16, lsl #16
    mov  x2, #0
    mov  x3, x20
    mov  x4, #0
    mov  x8, #220           // SYS_clone
    svc  #0
    tbnz x0, #63, clone_failed
    cbz  x0, worker

    // 4. Wait for the worker to get going, then for its exit to clear the word
    //    it pointed at.
    movz x9, #SPIN_LIMIT & 0xffff
    movk x9, #SPIN_LIMIT >> 16, lsl #16
1:  ldr  w10, [x24]
    cbnz w10, 2f
    subs x9, x9, #1
    b.eq worker_never_ran
    b    1b
2:  movz x9, #SPIN_LIMIT & 0xffff
    movk x9, #SPIN_LIMIT >> 16, lsl #16
3:  ldr  w10, [x21]
    cbz  w10, 4f
    subs x9, x9, #1
    b.eq worker_never_exited
    b    3b

    // 5. `set_tid_address` moved the clear-on-exit word, so the address `clone`
    //    installed still holds its sentinel.
4:  ldr  w10, [x20]
    cmp  w10, #0xbee
    b.ne clone_word_cleared
    ldr  w10, [x22]
    cmp  w10, #0x123
    b.ne main_word_touched

    mov  x0, #1
    adrp x1, ok_msg
    add  x1, x1, :lo12:ok_msg
    mov  x2, #7
    mov  x8, #64            // SYS_write
    svc  #0
    cmp  x0, #7
    b.ne write_failed
    mov  x0, #0
    mov  x8, #94            // SYS_exit_group
    svc  #0

// The worker: point the clear-on-exit word at its own slot, then exit.
worker:
    mov  x0, x21
    mov  x8, #96            // SYS_set_tid_address
    svc  #0
    mov  x23, x0
    mov  x8, #178           // SYS_gettid
    svc  #0
    cmp  x23, x0
    b.ne worker_tid_wrong
    mov  w9, #1
    str  w9, [x24]          // publish, so the parent stops waiting for us to start
    mov  x0, #0
    mov  x8, #93            // SYS_exit
    svc  #0

// One distinct exit code per failure mode.
main_tid_wrong:
    mov  x0, #1
    b    fail
main_word_touched:
    mov  x0, #2
    b    fail
mmap_failed:
    mov  x0, #3
    b    fail
clone_failed:
    mov  x0, #4
    b    fail
worker_never_ran:
    mov  x0, #5
    b    fail
worker_never_exited:
    mov  x0, #6
    b    fail
clone_word_cleared:
    mov  x0, #7
    b    fail
write_failed:
    mov  x0, #8
    b    fail
worker_tid_wrong:
    mov  x0, #9
fail:
    mov  x8, #94            // SYS_exit_group
    svc  #0

    .section .rodata
ok_msg:
    .ascii "settid\n"

    .data
    .align 2
main_word:
    .word 0x123
clone_word:
    .word 0xbee
worker_word:
    .word 0xdea
started:
    .word 0
