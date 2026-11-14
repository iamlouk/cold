// A guest that fails a syscall and keeps running. `write` to fd 7 is not one of
// the descriptors cold forwards, so it returns -EBADF in a0; the guest saves it,
// writes to stdout to prove it survived, and exits with the negated errno.
//
// A hello world never fails a syscall, which is how a broken thread pointer hid
// behind a green suite: libc reaches errno through TP, so the first *failed*
// syscall is the first thing that touches it.
//   rustc --target riscv64gc-unknown-none-elf --crate-type bin --emit=obj -O \
//         errno_riscv64.rs -o errno_riscv64.o
#![no_std]
#![no_main]

use core::arch::global_asm;

global_asm!(
    ".globl _start",
    ".text",
    "_start:",
    "li a7, 64",            // SYS_write
    "li a0, 7",             // not a descriptor cold forwards -> -EBADF
    "lla a1, msg",
    "li a2, 1",
    "ecall",
    "mv s0, a0",            // the errno, before the next syscall clobbers a0
    "li a7, 64",            // SYS_write, this time to stdout
    "li a0, 1",
    "lla a1, ok",
    "li a2, 3",
    "ecall",
    "neg a0, s0",           // exit with the errno as a positive number
    "li a7, 94",            // SYS_exit_group
    "ecall",
    ".data",
    "msg: .ascii \"x\"",
    "ok: .ascii \"ok\\n\"",
);

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
