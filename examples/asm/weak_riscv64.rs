// A weak definition of `pick` that returns 1. The strong one in
// weaklib_riscv64.rs returns 2 and must win regardless of link order.
//   rustc --target riscv64gc-unknown-none-elf --crate-type bin --emit=obj -O \
//         weak_riscv64.rs -o weak_riscv64.o
#![no_std]
#![no_main]

use core::arch::global_asm;

global_asm!(
    ".globl _start",
    ".text",
    "_start:",
    "call pick",
    "li a7, 94",            // SYS_exit_group
    "ecall",
    ".weak pick",
    ".text",
    "pick:",
    "li a0, 1",
    "ret",
);

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
